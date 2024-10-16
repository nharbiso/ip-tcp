package ipstack

import (
	"fmt"
	"ip/pkg/lnxconfig"
	"net"
	"net/netip"
	"time"

	ipv4header "github.com/brown-csci1680/iptcp-headers"
	"github.com/google/netstack/tcpip/header"
)

// -----------------------------------------------------------------------------
// Custom types representing the IP stack

const (
	routingStatic = 0
	routingRIP = 1
)
// Represents the IP stack for a host
type IPStack struct {
	// the routing mode (static or RIP)
	routingMode int
	// a routing table mapping known networks (identified by their prefix) to a 
	// table entry indicating how to send packets to that network (either an 
	// interface on that network or next hop IP)
	routingTable map[netip.Prefix]tableEntry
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
}

// Represents an interface
type interfaceInfo struct {
	name string					// name of the interface
	addr netip.Addr				// IP address of the interface
	network netip.Prefix		// network the interface is connected to
	vlinkConn *net.UDPConn	 	// underlying UDP connection for the interface
	enabled bool				// whether or not this interface is enabled or not

	neighbors map[netip.Addr]*net.UDPAddr 	// map between IP address and UDP addresses 
											// for direct neighbors of the given interface
}

const (
	interfaceEntry = 0
	staticHop = 1
	learnedHop = 2
)
// Represents the information regarding a routing table entry
type tableEntry struct {
	cost int				// cost of the given route, used for RIP (-1 for a static hop)
	entryType int			// type of the entry (either an interface or a next hop)
	interfaceName string	// the entry's interface's name
	nextHop netip.Addr		// the entry's address of the next hop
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
	routingTable := make(map[netip.Prefix]tableEntry)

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
			name: IFInfo.Name,
			addr: IFInfo.AssignedIP,
			network: IFInfo.AssignedPrefix,
			vlinkConn: udpConn,
			enabled: true,
			neighbors: interfaceToNeighbors[IFInfo.Name],
		}

		// Add interface to the routing table
		routingTable[IFInfo.AssignedPrefix] = tableEntry{
			cost: 0,
			entryType: interfaceEntry,
			interfaceName: IFInfo.Name,
		}
	}

	// Add any static routes to the routing table
	for network, dest := range config.StaticRoutes {
		routingTable[network] = tableEntry{
			cost: -1,
			entryType: staticHop,
			nextHop: dest,
		}
	}
	
	// Create the IP stack
	stack := &IPStack {
		routingMode: routingMode,
		routingTable: routingTable,
		interfaces: interfaces,
		handlers: make(map[uint8]HandlerFunc),
		ripNeighbors: config.RipNeighbors,
		ripPeriodicUpdateRate: config.RipPeriodicUpdateRate,
		ripTimeoutThreshold: config.RipTimeoutThreshold,
	}

	// Start listening on each interface
	for _, interfaceInfo := range stack.interfaces {
		go stack.interfaceListen(interfaceInfo)
	}

	// TODO: if RIP routing
	// - run goroutine that will periodically send updates to neighbors
	// - run goroutine that will periodically check for route timeouts

	return stack, nil
}

// Sends a given message of a certain protocol to the destination IP address
func (stack *IPStack) Send(dst netip.Addr, protocol uint8, msg []byte) (error) {
	sendAddr, sendInterface, err := stack.consultTable(dst)
	if err != nil {
		return err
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
			Version:  	4,
			Len:      	20, // header length is always 20 when no IP options
			TOS:      	0,
			TotalLen: 	ipv4header.HeaderLen + len(msg),
			ID:       	0,
			Flags:    	0,
			FragOff:  	0,
			TTL:      	startTTL,
			Protocol: 	int(protocol),
			Checksum: 	0, // must be 0 until checksum is computed
			Src:      	sendInterface.addr,
			Dst:      	dst,
			Options:  	[]byte{},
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
	RIPProtocolNum = 200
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

// A handler for RIP protocol packets
func RIPProtocolHandler(stack *IPStack, src netip.Addr, dst netip.Addr, ttl int, msg []byte) {
	// TODO: implement
}

// -----------------------------------------------------------------------------
// Private helper functions

// Sends the given message (must be less than 1380 bytes long) as a single UDP packet
// to the given final destination via the given interface
func sendPacket(ipHdr *ipv4header.IPv4Header, msg []byte, 
				sendInterface *interfaceInfo, sendAddr netip.Addr) (error) {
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

	bytesToSend := make([]byte, 0, len(headerBytes) + len(msg))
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
func (stack *IPStack) findClosestMatch(addr netip.Addr) (tableEntry, bool) {
	longestPrefixLen := -1
	var entryMatch tableEntry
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