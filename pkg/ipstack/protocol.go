package ipstack

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"ip/pkg/lnxconfig"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	ipv4header "github.com/brown-csci1680/iptcp-headers"
	"github.com/google/netstack/tcpip/header"
)

// -----------------------------------------------------------------------------
// Custom types representing the IP stack

const (
	routingStatic = 0
	routingRIP    = 1
)

// Represents the IP stack for a host
type IPStack struct {
	// the routing mode (static or RIP)
	routingMode int
	// a routing table mapping known networks (identified by their prefix) to a
	// table entry indicating how to send packets to that network (either an
	// interface on that network or next hop IP)
	routingTable map[netip.Prefix]*tableEntry
	// for all interfaces of this host, maps each interface's name to
	// a struct containing its metadata
	interfaces map[string]*interfaceInfo
	// maps a protocol number to any register handler function for that protocol
	handlers map[uint8]HandlerFunc

	// neighbors to exchange RIP messages with (unused if routing mode is static)
	ripNeighbors []netip.Addr
	// rate at which to update RIP neighbors (unused if routing mode is static)
	ripPeriodicUpdateRate time.Duration
	// time period after which routes in the routing table expire if no
	// RIP neighbor has shared information about it (unused if routing mode is static)
	ripTimeoutThreshold time.Duration
	// mutex for the routing table
	routingTableMutex sync.Mutex
}

// Represents an interface
type interfaceInfo struct {
	name      string       // name of the interface
	addr      netip.Addr   // IP address of the interface
	network   netip.Prefix // network the interface is connected to
	vlinkConn *net.UDPConn // underlying UDP connection for the interface
	enabled   bool         // whether or not this interface is enabled or not

	neighbors map[netip.Addr]*net.UDPAddr // map between IP address and UDP addresses
	// for direct neighbors of the given interface
}

const (
	interfaceEntry = 0
	staticHop      = 1
	learnedHop     = 2
)

// Represents the information regarding a routing table entry
type tableEntry struct {
	entryType     int        // type of the entry (either an interface or a next hop)
	interfaceName string     // the entry's interface's name
	nextHop       netip.Addr // the entry's address of the next hop
	cost          int        // cost of the given route, used for RIP (-1 for a static hop)
	lastUpdate    time.Time  // time of last update from RIP neighbor (for a learned hop)
}

const maxPacketSize = 1400 // bytes
const startTTL = 32

// -----------------------------------------------------------------------------
// Public API functions to be accessed by a host/router

// Initializes an IP stack based on a parsed configuration file
func InitIPStack(config *lnxconfig.IPConfig) (*IPStack, error) {
	routingMode := routingStatic
	if config.RoutingMode == lnxconfig.RoutingTypeRIP {
		routingMode = routingRIP
	}
	routingTable := make(map[netip.Prefix]*tableEntry)

	// Find all information regarding interfaces
	interfaceToNeighbors := make(map[string]map[netip.Addr]*net.UDPAddr)
	interfaces := make(map[string]*interfaceInfo, 0)
	for _, neighbor := range config.Neighbors {
		neighborUDPAddr, err := net.ResolveUDPAddr("udp4", neighbor.UDPAddr.String())
		if err != nil {
			return nil, err
		}
		if _, exists := interfaceToNeighbors[neighbor.InterfaceName]; !exists {
			interfaceToNeighbors[neighbor.InterfaceName] = make(map[netip.Addr]*net.UDPAddr)
		}
		interfaceToNeighbors[neighbor.InterfaceName][neighbor.DestAddr] = neighborUDPAddr
	}
	for _, IFInfo := range config.Interfaces {
		udpAddr, err := net.ResolveUDPAddr("udp4", IFInfo.UDPAddr.String())
		if err != nil {
			return nil, err
		}
		udpConn, err := net.ListenUDP("udp4", udpAddr)
		if err != nil {
			return nil, err
		}

		interfaces[IFInfo.Name] = &interfaceInfo{
			name:      IFInfo.Name,
			addr:      IFInfo.AssignedIP,
			network:   IFInfo.AssignedPrefix,
			vlinkConn: udpConn,
			enabled:   true,
			neighbors: interfaceToNeighbors[IFInfo.Name],
		}

		// Add interface to the routing table
		routingTable[IFInfo.AssignedPrefix] = &tableEntry{
			cost:          0,
			entryType:     interfaceEntry,
			interfaceName: IFInfo.Name,
		}
	}

	// Add any static routes to the routing table
	for network, dest := range config.StaticRoutes {
		routingTable[network] = &tableEntry{
			cost:      -1,
			entryType: staticHop,
			nextHop:   dest,
		}
	}

	// Create the IP stack
	stack := &IPStack{
		routingMode:           routingMode,
		routingTable:          routingTable,
		interfaces:            interfaces,
		handlers:              make(map[uint8]HandlerFunc),
		ripNeighbors:          config.RipNeighbors,
		ripPeriodicUpdateRate: config.RipPeriodicUpdateRate,
		ripTimeoutThreshold:   config.RipTimeoutThreshold,
		routingTableMutex:     sync.Mutex{},
	}

	// Start listening on each interface
	for _, interfaceInfo := range stack.interfaces {
		go stack.interfaceListen(interfaceInfo)
	}

	// If we are a router, set up for RIP protocol
	if routingMode == routingRIP {
		go stack.updateNeighbors()
		go stack.removeTimedOutRoutes()
		for _, neighbor := range stack.ripNeighbors {
			ripRequest := &ripMessage{
				command:    1,
				numEntries: 0,
				entries:    []ripMessageEntry{},
			}
			serializedMsg, _ := ripRequest.serialize()
			err := stack.Send(neighbor, RIPProtocolNum, serializedMsg)
			if err != nil {
				return nil, err
			}
		}
	}

	return stack, nil
}

// Sends a given message of a certain protocol to the destination IP address
func (stack *IPStack) Send(dst netip.Addr, protocol uint8, msg []byte) error {
	sendAddr, sendInterface, err := stack.consultTable(dst)
	if err != nil {
		return err
	}

	if !sendInterface.enabled {
		return fmt.Errorf("could not send packet: interface %s is disabled", sendInterface.name)
	}

	// Check if destination is ourself
	if dst == sendInterface.addr {
		if handler, exists := stack.handlers[protocol]; exists {
			handler(stack, sendInterface.addr, dst, startTTL, msg)
		}
		return nil
	}

	chunkSize := maxPacketSize - ipv4header.HeaderLen
	for start := 0; start < len(msg); start += chunkSize {
		end := start + chunkSize
		if end > len(msg) {
			end = len(msg)
		}

		ipHdr := &ipv4header.IPv4Header{
			Version:  4,
			Len:      20, // header length is always 20 when no IP options
			TOS:      0,
			TotalLen: ipv4header.HeaderLen + len(msg),
			ID:       0,
			Flags:    0,
			FragOff:  0,
			TTL:      startTTL,
			Protocol: int(protocol),
			Checksum: 0, // must be 0 until checksum is computed
			Src:      sendInterface.addr,
			Dst:      dst,
			Options:  []byte{},
		}
		err = sendPacket(ipHdr, msg[start:end], sendInterface, sendAddr)
		if err != nil {
			return err
		}
	}
	return nil
}

const (
	TestProtocolNum = 0
	RIPProtocolNum  = 200
)

// Registers a receiver handler for all IP packets of a given protocol to be processed by
// the given handler function
type HandlerFunc func(*IPStack, netip.Addr, netip.Addr, int, []byte)

func (stack *IPStack) RegisterRecvHandler(protocol uint8, callbackFunc HandlerFunc) {
	stack.handlers[protocol] = callbackFunc
}

// A handler for test protocol packets
func TestProtocolHandler(stack *IPStack, src netip.Addr, dst netip.Addr, ttl int, msg []byte) {
	fmt.Printf("Received test packet: Src: %s, Dst: %s, TTL: %d, Data: %s\n",
		src.String(), dst.String(), ttl, string(msg),
	)
}

// Struct representation of a RIP protocol message
const (
	ripHeaderSize = 4
	ripEntrySize  = 12
)

type ripMessage struct {
	command    uint16 // 1 for request, 2 for response
	numEntries uint16 // will not exceed 64
	entries    []ripMessageEntry
}
type ripMessageEntry struct {
	cost    uint32       // will not exceed 16 - 16 is inf
	network netip.Prefix // (de)serialized to/from uint32 byte representation of address/mask
}

// A handler for RIP protocol packets
func RIPProtocolHandler(stack *IPStack, src netip.Addr, dst netip.Addr, ttl int, msg []byte) {
	// fmt.Printf("Received RIP packet: Src: %s, Dst: %s, TTL: %d\n", // just for testing
	// 	src.String(), dst.String(), ttl,
	// )
	//  - deserialize message to RIP struct
	ripMsg, err := deserializeRIPMessage(msg)
	if err != nil {
		fmt.Printf("could not deserialize RIP message: %v", err)
	}
	//  - if message is a request, send back to source a RIP message with entire routing table
	if ripMsg.command == 1 {
		// use updateOne with entire table (entry == nil) to send back to source
		if stack.update(nil, src) != nil {
			fmt.Printf("could not send RIP update back to source %s", src.String())
		}
	}
	//  - if message is a response, update table appropriately (use lecture pseudocode)
	//    - if table updates, then send RIP message with *only what changed* (triggered update) to RIP neighbors
	if ripMsg.command == 2 {
		responseEntries := ripMsg.entries
		for _, entry := range responseEntries {
			oldEntry, found := stack.routingTable[entry.network]
			// new cost is old cost + received neighbor's cost from this node
			cNew := int(entry.cost) + 1
			if !found || (cNew > oldEntry.cost && src == oldEntry.nextHop) || (cNew < oldEntry.cost) && entry.cost != ripInf {
				newEntry := &tableEntry{
					cost:       cNew,
					entryType:  learnedHop,
					nextHop:    src,
					lastUpdate: time.Now(),
				}
				stack.routingTable[entry.network] = newEntry
				// send triggered update with this entry to neighbors
				for _, neighbor := range stack.ripNeighbors {
					stack.update(newEntry, neighbor)
				}
			} else if cNew == oldEntry.cost && src == oldEntry.nextHop {
				// refresh timeout in this case
				oldEntry.lastUpdate = time.Now()
			}
		}
	}
}

func (stack *IPStack) REPL() {
	scanner := bufio.NewReader(os.Stdin)
	for {
		input, _ := scanner.ReadString('\n')
		if len(input) == 0 {
			return
		}
		input = input[:len(input)-1] // remove trailing newline
		cmd := strings.Split(input, " ")
		if cmd[0] == "li" {
			if len(cmd) != 1 {
				fmt.Println("usage: li")
			} else {
				fmt.Println("Name\tAddr/Prefix\tState")
				for _, interfaceInfo := range stack.interfaces {
					if interfaceInfo.enabled {
						fmt.Printf("%s\t%s/%d\tup\n", interfaceInfo.name, interfaceInfo.addr.String(), interfaceInfo.network.Bits())
					} else {
						fmt.Printf("%s\t%s/%d\tdown\n", interfaceInfo.name, interfaceInfo.addr.String(), interfaceInfo.network.Bits())
					}
				}
			}
		} else if cmd[0] == "ln" {
			if len(cmd) != 1 {
				fmt.Println("usage: ln")
			} else {
				fmt.Println("Iface\tVIP\t UDPAddr")
				for _, interfaceInfo := range stack.interfaces {
					if interfaceInfo.enabled {
						for vip, udpAddr := range interfaceInfo.neighbors {
							fmt.Printf("%s\t%s %s\n", interfaceInfo.name, vip.String(), udpAddr.String())
						}
					}
				}
			}
		} else if cmd[0] == "lr" {
			if len(cmd) != 1 {
				fmt.Println("usage: lr")
			} else {
				fmt.Println("T\tPrefix\t\tNext hop\tCost")
				for network, entry := range stack.routingTable {
					if entry.entryType == interfaceEntry {
						fmt.Printf("L\t%s\tLOCAL:%s\t0\n", network.String(), entry.interfaceName)
					} else if entry.entryType == staticHop {
						fmt.Printf("S\t%s\t%s\t-\n", network.String(), entry.nextHop.String())
					} else if entry.entryType == learnedHop {
						fmt.Printf("R\t%s\t%s\t%d\n", network.String(), entry.nextHop.String(), entry.cost)
					}
				}
			}
		} else if cmd[0] == "down" {
			if len(cmd) != 2 {
				fmt.Println("usage: down <ifname>")
			} else {
				ifaceName := cmd[1]
				iface, exists := stack.interfaces[ifaceName]
				if !exists {
					fmt.Printf("error: interface %s does not exist\n", ifaceName)
				} else {
					iface.enabled = false
				}
			}
		} else if cmd[0] == "up" {
			if len(cmd) != 2 {
				fmt.Println("usage: up <ifname>")
			} else {
				ifaceName := cmd[1]
				iface, exists := stack.interfaces[ifaceName]
				if !exists {
					fmt.Printf("error: interface %s does not exist\n", ifaceName)
				} else {
					iface.enabled = true
				}
			}
		} else if cmd[0] == "send" {
			regexpSend := regexp.MustCompile(`^send\s+(\d+\.\d+\.\d+\.\d+)\s+(.+)$`)
			if match := regexpSend.FindStringSubmatch(input); match != nil {
				dstAddr, err := netip.ParseAddr(match[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing destination address: %v\n", err)
					continue
				}
				err = stack.Send(dstAddr, TestProtocolNum, []byte(match[2]))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error sending message: %v\n", err)
				}
			} else {
				fmt.Printf("usage: send <dst IP> <message>\n")
			}
		} else {
			fmt.Printf("invalid command: %s\n", input)
		}
	}
}

// -----------------------------------------------------------------------------
// Private helper functions for routing

// Sends the given message (must be less than 1380 bytes long) as a single UDP packet
// to the given final destination via the given interface
func sendPacket(ipHdr *ipv4header.IPv4Header, msg []byte,
	sendInterface *interfaceInfo, sendAddr netip.Addr) error {
	headerBytes, err := ipHdr.Marshal()
	if err != nil {
		return fmt.Errorf("could not marshal IP header: %v", err)
	}

	// (re)compute the checksum
	ipHdr.Checksum = int(findChecksum(headerBytes))

	headerBytes, err = ipHdr.Marshal()
	if err != nil {
		return fmt.Errorf("could not marshal IP header: %v", err)
	}

	bytesToSend := make([]byte, 0, len(headerBytes)+len(msg))
	bytesToSend = append(bytesToSend, headerBytes...)
	bytesToSend = append(bytesToSend, msg...)

	udpSendAddr, exists := sendInterface.neighbors[sendAddr]
	if !exists {
		return fmt.Errorf("could not send packet: no known virtual link layer address for %s", sendAddr.String())
	}
	_, err = sendInterface.vlinkConn.WriteToUDP(bytesToSend, udpSendAddr)
	if err != nil {
		return fmt.Errorf("could not send packet: %v", err)
	}
	return nil
}

// For a given IP, consults the routing table to find the IP address to send
// to and the interface via which to send the IP packet
func (stack *IPStack) consultTable(addr netip.Addr) (netip.Addr, *interfaceInfo, error) {
	sendAddr := addr
	entryMatch, found := stack.findClosestMatch(addr)
	if !found {
		return netip.Addr{}, nil, fmt.Errorf(
			"could not find an entry within the routing table matching the IP %s",
			addr.String(),
		)
	}

	// Only found an next hop IP, need to find the interface to send by
	if entryMatch.entryType != interfaceEntry {
		sendAddr = entryMatch.nextHop
		entryMatch, found = stack.findClosestMatch(sendAddr)
		if !found || entryMatch.entryType != interfaceEntry {
			return netip.Addr{}, nil, fmt.Errorf(
				"could not find an interface within the routing table matching the next hop IP %s for IP %s",
				sendAddr.String(), addr.String(),
			)
		}
	}

	interfaceInfo, exists := stack.interfaces[entryMatch.interfaceName]
	if !exists {
		return netip.Addr{}, nil, fmt.Errorf(
			"could not find an interface with the name \"%s\" corresponding to routing table entry",
			entryMatch.interfaceName,
		)
	}
	return sendAddr, interfaceInfo, nil
}

// Finds the entry in the routing table with the longest prefix match with the
// given address, returning a boolean if one was found, along with said entry if so
func (stack *IPStack) findClosestMatch(addr netip.Addr) (*tableEntry, bool) {
	longestPrefixLen := -1
	var entryMatch *tableEntry
	for prefix, entry := range stack.routingTable {
		if prefix.Contains(addr) && prefix.Bits() > longestPrefixLen {
			entryMatch = entry
			longestPrefixLen = prefix.Bits()
		}
	}
	return entryMatch, longestPrefixLen >= 0
}

// Listens on a given interface, processing any received IP packets
func (stack *IPStack) interfaceListen(interfaceInfo *interfaceInfo) {
messageLoop:
	for {
		buffer := make([]byte, maxPacketSize)

		numRead, _, err := interfaceInfo.vlinkConn.ReadFromUDP(buffer)
		if err != nil {
			fmt.Println("Error reading from UDP socket:", err)
			continue
		}

		// Ignore any received messages if the interface is disabled
		if !interfaceInfo.enabled {
			continue
		}

		ipHdr, err := ipv4header.ParseHeader(buffer)
		if err != nil {
			fmt.Println("Error parsing header:", err)
			continue
		}
		headerSize := ipHdr.Len

		headerBytes := buffer[:headerSize]
		checksumFromHeader := uint16(ipHdr.Checksum)

		if !validateChecksum(headerBytes, checksumFromHeader) {
			fmt.Println("Received IP packet with invalid checksum, dropping...")
			continue
		}
		if ipHdr.TotalLen != numRead {
			fmt.Printf("Received IP packet whose a declared length (%d) does not match its actual length (%d), dropping...\n", ipHdr.TotalLen, numRead)
			continue
		}
		if ipHdr.TTL == 0 {
			fmt.Println("Received IP packet with TTL of 0, dropping...")
			continue
		}
		ipHdr.TTL -= 1

		msg := buffer[headerSize:numRead]

		// Destination is this host (any of its interfaces), find handler to process packet
		for _, hostInterface := range stack.interfaces {
			if ipHdr.Dst == hostInterface.addr {
				if handler, exists := stack.handlers[uint8(ipHdr.Protocol)]; exists {
					handler(stack, ipHdr.Src, ipHdr.Dst, ipHdr.TTL, msg)
				}
				continue messageLoop
			}
		}

		// Otherwise, need to forward packet to next hop
		ipHdr.Checksum = 0 // reset checksum to be recomputed
		sendAddr, sendInterface, err := stack.consultTable(ipHdr.Dst)
		if err != nil {
			fmt.Printf("Error forwarding packet: %v", err)
			continue
		}
		err = sendPacket(ipHdr, msg, sendInterface, sendAddr)
		if err != nil {
			fmt.Printf("Error forwarding packet: %v", err)
		}
	}
}

// Finds the checksum of an IP header with its checksum value set to 0
func findChecksum(b []byte) uint16 {
	return header.Checksum(b, 0) ^ 0xffff
}

// Determines if the given checksum is correct for an IP header, given the
// current checksum value stored in the header
func validateChecksum(b []byte, checksumFromHeader uint16) bool {
	return header.Checksum(b, checksumFromHeader) == checksumFromHeader
}

// -----------------------------------------------------------------------------
// Private helper functions for RIP

// Serializes a RIP message to a slice of bytes
func (msg *ripMessage) serialize() ([]byte, error) {
	msgBuf := new(bytes.Buffer)
	err := binary.Write(msgBuf, binary.BigEndian, msg.command)
	if err != nil {
		return nil, err
	}
	err = binary.Write(msgBuf, binary.BigEndian, msg.numEntries)
	if err != nil {
		return nil, err
	}

	for _, entry := range msg.entries {
		err = binary.Write(msgBuf, binary.BigEndian, entry.cost)
		if err != nil {
			return nil, err
		}
		err = binary.Write(msgBuf, binary.BigEndian, entry.network.Addr().As4())
		if err != nil {
			return nil, err
		}
		prefix := ^uint32(0) << (32 - entry.network.Bits())
		err = binary.Write(msgBuf, binary.BigEndian, prefix)
		if err != nil {
			return nil, err
		}
	}
	return msgBuf.Bytes(), nil
}

func deserializeRIPMessage(msgBuf []byte) (*ripMessage, error) {
	if len(msgBuf) < ripHeaderSize {
		return nil, fmt.Errorf("received RIP message with a length of %d bytes, must be at least %d bytes", len(msgBuf), ripHeaderSize)
	}
	command := uint16(binary.BigEndian.Uint16(msgBuf[:2]))
	numEntries := uint16(binary.BigEndian.Uint16(msgBuf[2:4]))

	expectedLen := ripHeaderSize + ripEntrySize*int(numEntries)
	if len(msgBuf) != expectedLen {
		return nil, fmt.Errorf(
			"received RIP message with an expected length of %d bytes having "+
				"%d entries, instead has a length of %d bytes",
			expectedLen, numEntries, len(msgBuf),
		)
	}

	entries := make([]ripMessageEntry, 0, numEntries)
	for i := ripHeaderSize; i < expectedLen; i += ripEntrySize {
		addrBytes := msgBuf[i+4 : i+8]
		maskBytes := msgBuf[i+8 : i+12]

		addr := netip.AddrFrom4([4]byte{addrBytes[0], addrBytes[1], addrBytes[2], addrBytes[3]})
		maskBits := bits.OnesCount8(maskBytes[0]) + bits.OnesCount8(maskBytes[1]) +
			bits.OnesCount8(maskBytes[2]) + bits.OnesCount8(maskBytes[3])

		entries = append(entries, ripMessageEntry{
			cost:    uint32(binary.BigEndian.Uint32(msgBuf[i : i+4])),
			network: netip.PrefixFrom(addr, maskBits),
		})
	}

	return &ripMessage{
		command:    command,
		numEntries: numEntries,
		entries:    entries,
	}, nil
}

const (
	ripInf = 16
)

// Will periodically update any RIP neighbors with the contents of
// the entire table
func (stack *IPStack) updateNeighbors() {
	ticker := time.NewTicker(stack.ripPeriodicUpdateRate)
	defer ticker.Stop()
	for {
		<-ticker.C
		for _, neighbor := range stack.ripNeighbors {
			stack.update(nil, neighbor)
		}
	}
}

// Will update any RIP neighbors with either the contents of the entire table
// or a single updated (triggered) entry
func (stack *IPStack) update(entry *tableEntry, dst netip.Addr) error {
	var ripEntries []ripMessageEntry
	if entry == nil {
		// whole table
		for network, entry := range stack.routingTable {
			cost := entry.cost
			// split horizon with poisoned reverse
			if entry.nextHop == dst {
				cost = ripInf
			}
			ripEntries = append(ripEntries, ripMessageEntry{
				cost:    uint32(cost),
				network: network,
			})
		}
	} else {
		// single entry
		for tableNetwork, tableEntry := range stack.routingTable {
			if tableEntry == entry {
				// address split horizon with poisoned reverse
				cost := entry.cost
				if entry.nextHop == dst {
					cost = ripInf
				}
				ripEntries = append(ripEntries, ripMessageEntry{
					cost:    uint32(cost),
					network: tableNetwork,
				})
				break
			} else {
				continue
			}
		}
	}

	msg := &ripMessage{
		command:    2,
		numEntries: uint16(len(ripEntries)),
		entries:    ripEntries,
	}
	serializedMsg, err := msg.serialize()
	if err != nil {
		return err
	}
	return stack.Send(dst, RIPProtocolNum, serializedMsg)
}

// Will periodically check the routing table for any routes
// that have not been updated since the last check
func (stack *IPStack) removeTimedOutRoutes() {
	ticker := time.NewTicker(stack.ripTimeoutThreshold)
	defer ticker.Stop()
	defer stack.routingTableMutex.Unlock()
	for {
		tickTime := <-ticker.C
		// iterate through routing table, if any entry has not been updated in
		// the last ripTimeoutThreshold, remove it
		toDelete := []netip.Prefix{}

		stack.routingTableMutex.Lock()
		for network, entry := range stack.routingTable {
			if entry.entryType == learnedHop && tickTime.Sub(entry.lastUpdate) > stack.ripTimeoutThreshold {
				// set cost to inf
				entry.cost = ripInf
				// send triggered update to neighbors
				for _, neighbor := range stack.ripNeighbors {
					if stack.update(entry, neighbor) != nil {
						fmt.Printf("could not send RIP update to neighbor %v\n", neighbor)
					}
				}
				// mark entry for deletion
				toDelete = append(toDelete, network)
				fmt.Printf("deleting entry %v from routing table\n", network)
			}
		}

		for _, network := range toDelete {
			delete(stack.routingTable, network)
		}
		stack.routingTableMutex.Unlock()
	}
}
