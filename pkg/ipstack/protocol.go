package ipstack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"ip/pkg/lnxconfig"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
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
	// mutex for accessing the routing table
	routingTableMutex sync.RWMutex

	// for all interfaces of this host, maps each interface's name to
	// a struct containing its metadata
	interfaces map[string]*interfaceInfo

	// maps a protocol number to any register handler function for that protocol
	handlers map[uint8]HandlerFunc
	// mutex for accessing the handlers
	handlersMutex sync.RWMutex

	// neighbors to exchange RIP messages with (unused if routing mode is static)
	ripNeighbors []netip.Addr
	// rate at which to update RIP neighbors (unused if routing mode is static)
	ripPeriodicUpdateRate time.Duration
	// time period after which routes in the routing table expire if no
	// RIP neighbor has shared information about it (unused if routing mode is static)
	ripTimeoutThreshold time.Duration
}

// Represents an interface
type interfaceInfo struct {
	name      string       // name of the interface
	addr      netip.Addr   // IP address of the interface
	network   netip.Prefix // network the interface is connected to
	vlinkConn *net.UDPConn // underlying UDP connection for the interface
	enabled   uint32       // whether or not this interface is enabled (1) or not (0)

	// map between IP address and UDP addresses for direct neighbors of the given interface
	neighbors map[netip.Addr]*net.UDPAddr 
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
	cost          int        // cost of the given route, used for RIP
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
			return nil, fmt.Errorf("could not resolve neighbor's UDP address: %v", err)
		}
		if _, exists := interfaceToNeighbors[neighbor.InterfaceName]; !exists {
			interfaceToNeighbors[neighbor.InterfaceName] = make(map[netip.Addr]*net.UDPAddr)
		}
		interfaceToNeighbors[neighbor.InterfaceName][neighbor.DestAddr] = neighborUDPAddr
	}
	for _, IFInfo := range config.Interfaces {
		udpAddr, err := net.ResolveUDPAddr("udp4", IFInfo.UDPAddr.String())
		if err != nil {
			return nil, fmt.Errorf("could not resolve interface %s's UDP address: %v",
				IFInfo.Name, err,
			)
		}
		udpConn, err := net.ListenUDP("udp4", udpAddr)
		if err != nil {
			return nil, fmt.Errorf("could not listen on interface %s: %v",
				IFInfo.Name, err,
			)
		}

		interfaces[IFInfo.Name] = &interfaceInfo{
			name:      IFInfo.Name,
			addr:      IFInfo.AssignedIP,
			network:   IFInfo.AssignedPrefix,
			vlinkConn: udpConn,
			enabled:   1,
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
			cost:      0,
			entryType: staticHop,
			nextHop:   dest,
		}
	}

	// Create the IP stack
	stack := &IPStack{
		routingMode:           routingMode,
		routingTable:          routingTable,
		routingTableMutex:     sync.RWMutex{},
		interfaces:            interfaces,
		handlers:              make(map[uint8]HandlerFunc),
		handlersMutex: 		   sync.RWMutex{},
		ripNeighbors:          config.RipNeighbors,
		ripPeriodicUpdateRate: config.RipPeriodicUpdateRate,
		ripTimeoutThreshold:   config.RipTimeoutThreshold,
	}

	// Start listening on each interface
	for _, interfaceInfo := range stack.interfaces {
		go stack.interfaceListen(interfaceInfo)
	}

	// If we are a router, set up for RIP protocol
	if routingMode == routingRIP {
		go stack.updateNeighbors() 		// send periodic RIP updates to neighbors
		go stack.removeTimedOutRoutes()	// periodically check for timed out routes
		
		// Send RIP requests to all neighbors
		ripRequest := &ripMessage{
			command:    ripRequest,
			entries:    []ripMessageEntry{},
		}
		serializedRqst, err := ripRequest.serialize()
		if err != nil {
			return nil, fmt.Errorf(
				"could not serialize RIP request message for RIP neighbors: %v", err,
			)
		}
		for _, neighbor := range stack.ripNeighbors {
			err = stack.Send(neighbor, RIPProtocolNum, serializedRqst)
			if err != nil {
				return nil, fmt.Errorf(
					"could not send RIP request message to RIP neighbor: %v", err,
				)
			}
		}
	}

	return stack, nil
}

// Sends a packet of a given protocol containing the given message to the destination IP address
func (stack *IPStack) Send(dst netip.Addr, protocol uint8, msg []byte) error {
	if(len(msg) > maxPacketSize - ipv4header.HeaderLen) {
		return fmt.Errorf(
			"could not send packet: length of message (%d) exceeded maximum number of bytes (%d)", 
			len(msg), maxPacketSize - ipv4header.HeaderLen,
		)
	}

	if protocol != RIPProtocolNum {
		// for RIP updates, table will already be locked as sent entries
		// will contain routing table contents
		stack.routingTableMutex.RLock()
	}
	sendAddr, sendInterface, err := stack.consultTable(dst)
	if err != nil {
		return err
	}
	if protocol != RIPProtocolNum {
		stack.routingTableMutex.RUnlock()
	}

	if atomic.LoadUint32(&sendInterface.enabled) == 0 {
		if protocol == RIPProtocolNum {
			return nil // silently error for RIP updates
		}
		return fmt.Errorf("could not send packet: interface %s is disabled", sendInterface.name)
	}

	// Check if destination is ourself
	if dst == sendInterface.addr {
		stack.handlersMutex.RLock()
		if handler, exists := stack.handlers[protocol]; exists {
			handler(stack, sendInterface.addr, dst, startTTL, msg)
		}
		stack.handlersMutex.RUnlock()
		return nil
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
	return sendPacket(ipHdr, msg, sendInterface, sendAddr)
}

const (
	TestProtocolNum = 0
	RIPProtocolNum  = 200
)

// Registers a receiver handler for a given protocol; all IP packets of a said protocol
// will be processed by the given handler function
type HandlerFunc func(*IPStack, netip.Addr, netip.Addr, int, []byte)
func (stack *IPStack) RegisterRecvHandler(protocol uint8, callbackFunc HandlerFunc) {
	stack.handlersMutex.Lock()
	stack.handlers[protocol] = callbackFunc
	stack.handlersMutex.Unlock()
}

// A handler for test protocol packets
func TestProtocolHandler(stack *IPStack, src netip.Addr, dst netip.Addr, ttl int, msg []byte) {
	fmt.Printf("Received test packet: Src: %s, Dst: %s, TTL: %d, Data: %s\n",
		src.String(), dst.String(), ttl, string(msg),
	)
}


const (
	ripHeaderSize = 4
	ripEntrySize  = 12

	ripInf 		  = 16
	maxEntries    = 64

	ripRequest	  = 1
	ripResponse	  = 2
)

// Struct representation of a RIP protocol message
type ripMessage struct {
	command    uint16 // either ripRequest or ripResponse
	entries    []ripMessageEntry // at most 64 entries
}
type ripMessageEntry struct {
	cost    uint32       // at most 16 (infinity)
	network netip.Prefix // (de)serialized to/from uint32 byte representation of address/mask
}

// A handler for RIP protocol packets
func RIPProtocolHandler(stack *IPStack, src netip.Addr, dst netip.Addr, ttl int, msg []byte) {
	// Deserialize message to RIP struct
	ripMsg, err := deserializeRIPMsg(msg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: could not deserialize RIP message: %v\n", err)
	}

	// If message is a request, send back to source a RIP message with entire routing table
	if ripMsg.command == ripRequest {
		stack.routingTableMutex.RLock()
		err := stack.sendRIPUpdate(src, stack.routingTable)
		if err != nil {
			fmt.Fprintf(os.Stderr, 
				"Error: could not send RIP update to requesting source %s: %v\n", 
				src.String(), err,
			)
		}
		stack.routingTableMutex.RUnlock()
	}
	// If message is a response, update table appropriately
	//  - If table updates, then send RIP message with *only what changed* 
	//    (triggered update) to RIP neighbors
	if ripMsg.command == ripResponse {
		updatedEntries := make(map[netip.Prefix]*tableEntry)
		stack.routingTableMutex.Lock()
		for _, msgEntry := range ripMsg.entries {
			if msgEntry.cost == ripInf { // unreachable
				continue
			}

			routeEntry, found := stack.routingTable[msgEntry.network]
			newCost := int(msgEntry.cost) + 1 // old cost + cost to received neighbor from this host
			if !found || (newCost < routeEntry.cost) || 
			   (newCost > routeEntry.cost && src == routeEntry.nextHop) {
				// new route, same one but with worst cost, or better one => need to update table
				newEntry := &tableEntry{
					entryType: 	learnedHop,
					nextHop:	src,
					cost:		newCost,
					lastUpdate: time.Now(),
				}
				stack.routingTable[msgEntry.network] = newEntry
				updatedEntries[msgEntry.network] = newEntry
			} else if newCost == routeEntry.cost && src == routeEntry.nextHop {
				// same route, refresh last updated time
				routeEntry.lastUpdate = time.Now()
			}
		}

		// Send triggered update with updated entries to neighbors
		if len(updatedEntries) > 0 {
			for _, neighbor := range stack.ripNeighbors {
				err := stack.sendRIPUpdate(neighbor, updatedEntries)
				if err != nil {
					fmt.Fprintf(os.Stderr, 
						"Error: could not send RIP update to neighbor %s: %v\n", 
						neighbor.String(), err,
					)
				}
			}
		}
		stack.routingTableMutex.Unlock()
	}
}

func (stack *IPStack) PrintInterfaces() {
	fmt.Println("Name\tAddr/Prefix\tState")
	for _, interfaceInfo := range stack.interfaces {
		if atomic.LoadUint32(&interfaceInfo.enabled) == 1 {
			fmt.Printf("%s\t%s/%d\tup\n", interfaceInfo.name, interfaceInfo.addr.String(), interfaceInfo.network.Bits())
		} else {
			fmt.Printf("%s\t%s/%d\tdown\n", interfaceInfo.name, interfaceInfo.addr.String(), interfaceInfo.network.Bits())
		}
	}
}

func (stack *IPStack) PrintNeighbors() {
	fmt.Println("Iface\tVIP\tUDPAddr")
	for _, interfaceInfo := range stack.interfaces {
		if atomic.LoadUint32(&interfaceInfo.enabled) == 1 {
			for vip, udpAddr := range interfaceInfo.neighbors {
				fmt.Printf("%s\t%s\t%s\n", interfaceInfo.name, vip.String(), udpAddr.String())
			}
		}
	}
}

func (stack *IPStack) PrintRoutes() {
	fmt.Println("T\tPrefix\t\tNext hop\tCost")
	stack.routingTableMutex.RLock()
	for network, entry := range stack.routingTable {
		if entry.entryType == interfaceEntry {
			fmt.Printf("L\t%s\tLOCAL:%s\t0\n", network.String(), entry.interfaceName)
		} else if entry.entryType == staticHop {
			fmt.Printf("S\t%s\t%s\t-\n", network.String(), entry.nextHop.String())
		} else if entry.entryType == learnedHop {
			fmt.Printf("R\t%s\t%s\t%d\n", network.String(), entry.nextHop.String(), entry.cost)
		}
	}
	stack.routingTableMutex.RUnlock()
}

func (stack *IPStack) DisableInterface(ifaceName string) error {
	iface, exists := stack.interfaces[ifaceName]
	if !exists {
		return fmt.Errorf("interface %s does not exist", ifaceName)
	}
	atomic.StoreUint32(&iface.enabled, 0)
	return nil
}

func (stack *IPStack) EnableInterface(ifaceName string) error {
	iface, exists := stack.interfaces[ifaceName]
	if !exists {
		return fmt.Errorf("interface %s does not exist", ifaceName)
	}
	atomic.StoreUint32(&iface.enabled, 1)
	return nil
}

func (stack *IPStack) GetInterfaces() []string {
	ifnames := make([]string, 0, len(stack.interfaces))
	for ifname := range stack.interfaces {
		ifnames = append(ifnames, ifname)
	}
	return ifnames
}

func (stack *IPStack) GetInterfaceIP(ifname string) (netip.Addr, error) {
	interfaceInfo, exists := stack.interfaces[ifname]
	if !exists {
		return netip.Addr{}, fmt.Errorf("interface %s does not exist", ifname)
	}
	return interfaceInfo.addr, nil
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
// The routing table's mutex *must* be read-locked before calling
func (stack *IPStack) consultTable(addr netip.Addr) (netip.Addr, *interfaceInfo, error) {
	sendAddr := addr
	entryMatch, found := stack.findClosestMatch(addr)
	if !found {
		return netip.Addr{}, nil, fmt.Errorf(
			"could not find an entry within the routing table matching the IP %s",
			addr.String(),
		)
	}

	// Only found a next hop IP, need to find the interface to send by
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
// The routing table's mutex *must* be read-locked before calling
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

		// Drop any received packets if the interface is disabled
		if atomic.LoadUint32(&interfaceInfo.enabled) == 0 {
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
				stack.handlersMutex.RLock()
				if handler, exists := stack.handlers[uint8(ipHdr.Protocol)]; exists {
					handler(stack, ipHdr.Src, ipHdr.Dst, ipHdr.TTL, msg)
				}
				stack.handlersMutex.RUnlock()
				continue messageLoop
			}
		}

		// Otherwise, need to forward packet to next hop
		ipHdr.Checksum = 0 // reset checksum to be recomputed
		sendAddr, sendInterface, err := stack.consultTable(ipHdr.Dst)
		if err != nil {
			fmt.Printf("Could not forward packet: %v, dropping...\n", err)
			continue
		}
		err = sendPacket(ipHdr, msg, sendInterface, sendAddr)
		if err != nil {
			fmt.Printf("Could not forward packet: %v, dropping...\n", err)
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
	if msg.command != ripRequest && msg.command != ripResponse {
		return nil, fmt.Errorf("invalid command type: %d", msg.command)
	}
	if msg.command == ripRequest && len(msg.entries) != 0 {
		return nil, fmt.Errorf("encountered a RIP request with a non-zero (%d) number of entries", len(msg.entries))
	}
	if len(msg.entries) > maxEntries {
		return nil, fmt.Errorf(
			"number of entries (%d) exceeded maximum (%d)", 
			len(msg.entries), maxEntries,
		)
	}

	msgBuf := new(bytes.Buffer)
	err := binary.Write(msgBuf, binary.BigEndian, msg.command)
	if err != nil {
		return nil, err
	}
	err = binary.Write(msgBuf, binary.BigEndian, uint16(len(msg.entries)))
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

func deserializeRIPMsg(msgBuf []byte) (*ripMessage, error) {
	if len(msgBuf) < ripHeaderSize {
		return nil, fmt.Errorf(
			"received RIP message with a length of %d bytes, must be at least %d bytes", 
			len(msgBuf), ripHeaderSize,
		)
	}
	command := uint16(binary.BigEndian.Uint16(msgBuf[:2]))
	numEntries := uint16(binary.BigEndian.Uint16(msgBuf[2:4]))

	if command != ripRequest && command != ripResponse {
		return nil, fmt.Errorf("received RIP message with invalid command type: %d", command)
	}
	if command == ripRequest && numEntries != 0 {
		return nil, fmt.Errorf("received RIP request with nonzero (%d) number of entries", numEntries)
	}
	if numEntries > maxEntries {
		return nil, fmt.Errorf(
			"received RIP message with number of entries (%d) exceeding maximum (%d)", 
			numEntries, maxEntries,
		)
	}
	expectedLen := ripHeaderSize + ripEntrySize * int(numEntries)
	if len(msgBuf) != expectedLen {
		return nil, fmt.Errorf(
			"received RIP message with an expected length of %d bytes having " +
				"%d entries, instead has a length of %d bytes",
			expectedLen, numEntries, len(msgBuf),
		)
	}

	entries := make([]ripMessageEntry, 0, numEntries)
	for i := ripHeaderSize; i < expectedLen; i += ripEntrySize {
		cost := uint32(binary.BigEndian.Uint32(msgBuf[i:i+4]))
		if cost > ripInf {
			return nil, fmt.Errorf(
				"received RIP message with cost %d exceeding infinity (%d)", cost, ripInf,
			)
		}

		addrBytes := msgBuf[i+4:i+8]
		maskBytes := msgBuf[i+8:i+12]
		addr := netip.AddrFrom4([4]byte{addrBytes[0], addrBytes[1], addrBytes[2], addrBytes[3]})
		maskBits := bits.OnesCount8(maskBytes[0]) + bits.OnesCount8(maskBytes[1]) +
			bits.OnesCount8(maskBytes[2]) + bits.OnesCount8(maskBytes[3])

		entries = append(entries, ripMessageEntry{
			cost:    cost,
			network: netip.PrefixFrom(addr, maskBits),
		})
	}

	return &ripMessage{
		command: command,
		entries: entries,
	}, nil
}

// Will update a given RIP neighbor with the contents of the given table
// The routing table's mutex *must* be read-locked before calling
func (stack *IPStack) sendRIPUpdate(dst netip.Addr, routeTable map[netip.Prefix]*tableEntry) error {
	ripEntries := make([]ripMessageEntry, 0, len(routeTable))
	for network, entry := range routeTable {
		cost := entry.cost
		if entry.nextHop == dst { // split horizon with poisoned reverse
			cost = ripInf
		}
		ripEntries = append(ripEntries, ripMessageEntry{
			cost: 	uint32(cost),
			network: network,
		})
	}

	msg := &ripMessage{
		command: ripResponse,
		entries: ripEntries,
	}
	serializedMsg, err := msg.serialize()
	if err != nil {
		return err
	}
	return stack.Send(dst, RIPProtocolNum, serializedMsg)
}

// Will periodically update any RIP neighbors with the contents of the entire table
func (stack *IPStack) updateNeighbors() {
	ticker := time.NewTicker(stack.ripPeriodicUpdateRate)
	defer ticker.Stop()
	for {
		<-ticker.C
		stack.routingTableMutex.RLock()
		for _, neighbor := range stack.ripNeighbors {
			err := stack.sendRIPUpdate(neighbor, stack.routingTable)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error: could not send periodic RIP update to neighbor: %v\n", err)
			}
		}
		stack.routingTableMutex.RUnlock()
	}
}

// Will periodically check the routing table for any routes
// that have not been updated within the given threshold
func (stack *IPStack) removeTimedOutRoutes() {
	ticker := time.NewTicker(stack.ripTimeoutThreshold)
	defer ticker.Stop()
	for {
		tickTime := <-ticker.C

		// Iterate through routing table, if any entry has not been updated in
		// the last ripTimeoutThreshold, remove it
		timedOut := make(map[netip.Prefix]*tableEntry)
		stack.routingTableMutex.Lock()
		for network, entry := range stack.routingTable {
			if entry.entryType == learnedHop && tickTime.Sub(entry.lastUpdate) > stack.ripTimeoutThreshold {
				entry.cost = ripInf
				timedOut[network] = entry
			}
		}
		
		if len(timedOut) > 0 {
			for _, neighbor := range stack.ripNeighbors {
				err := stack.sendRIPUpdate(neighbor, timedOut)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: could not send triggered timed-out RIP update to neighbor: %v\n", err)
				}
			}
		}

		for network := range timedOut {
			delete(stack.routingTable, network)
		}
		stack.routingTableMutex.Unlock()
	}
}
