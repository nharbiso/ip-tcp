package tcpstack

import (
	"fmt"
	"ip/pkg/ipstack"
	"net/netip"
	"os"

	"math/rand"

	"github.com/google/netstack/tcpip/header"
)

// -----------------------------------------------------------------------------
// Custom types representing the TCP stack

// TCP connection states
const (
	CLOSED = iota
	LISTEN
	SYN_SENT
	SYN_RECEIVED
	ESTABLISHED
)

const (
	TCPProtocolNumber = 6

	minPortNum uint16 = 20000
	maxPortNum uint16 = ^uint16(0)
	maxSeqNum  uint32 = ^uint32(0)
)

type TCPStack struct {
	ipStack     *ipstack.IPStack
	srcIP       netip.Addr
	connections map[connIden]Socket
}

type connIden struct {
	srcIP    netip.Addr
	srcPort  uint16
	destIP   netip.Addr
	destPort uint16
}

type Socket interface {
	Close() error
}

type TCPListener struct {
	tcpStack   *TCPStack
	listenPort uint16

	state int

	packetChan chan tcpMsg

	id int
}

type TCPConn struct {
	tcpStack *TCPStack
	srcPort  uint16
	destAddr netip.Addr
	destPort uint16

	state int

	startSendSeqNum uint32
	nextSendSeqNum  uint32
	startRecvSeqNum uint32
	nextRecvSeqNum  uint32

	packetChan chan tcpMsg

	id int
}

type tcpMsg struct {
	srcAddr netip.Addr
	header  header.TCPFields
	payload []byte
}

var currSocketID = 0

// -----------------------------------------------------------------------------
// Public API functions to be accessed by a host/router

// Initializes an TCP stack based on a parsed configuration file
func InitTCPStack(ipStack *ipstack.IPStack) (*TCPStack, error) {
	interfaces := ipStack.GetInterfaces()
	if len(interfaces) != 1 {
		return nil, fmt.Errorf(
			"host has %d interfaces, could not determine source IP",
			len(interfaces),
		)
	}
	sourceIP, err := ipStack.GetInterfaceIP(interfaces[0])
	if err != nil {
		return nil, err
	}

	tcpStack := &TCPStack{
		ipStack:     ipStack,
		srcIP:       sourceIP,
		connections: make(map[connIden]Socket),
	}
	ipStack.RegisterRecvHandler(TCPProtocolNumber, getTCPHandler(tcpStack))
	return tcpStack, nil
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPListener

func (stack *TCPStack) Listen(port uint16) (*TCPListener, error) {
	listener := &TCPListener{
		tcpStack:   stack,
		listenPort: port,
		state:      LISTEN,
		packetChan: make(chan tcpMsg),
		id:         currSocketID,
	}
	currSocketID++
	listenIden := connIden{srcPort: port}
	stack.connections[listenIden] = listener
	return listener, nil
}

func (listener *TCPListener) Accept() (*TCPConn, error) {
	conn := &TCPConn{
		tcpStack:        listener.tcpStack,
		srcPort:         listener.listenPort,
		state:           CLOSED,
		startSendSeqNum: uint32(rand.Intn(int(maxSeqNum))),
		packetChan:      make(chan tcpMsg),
		id:              currSocketID,
	}
	currSocketID++
	// Wait for SYN message
	for {
		tcpMsg := <-listener.packetChan
		if tcpMsg.header.Flags == header.TCPFlagSyn {
			conn.nextSendSeqNum = conn.startSendSeqNum + 1
			conn.startRecvSeqNum = tcpMsg.header.SeqNum
			conn.nextRecvSeqNum = conn.startRecvSeqNum + 1

			conn.destAddr = tcpMsg.srcAddr
			conn.destPort = tcpMsg.header.SrcPort
			break
		}
	}
	conn.state = SYN_RECEIVED
	connIden := connIden{
		srcIP:    listener.tcpStack.srcIP,
		srcPort:  listener.listenPort,
		destIP:   conn.destAddr,
		destPort: conn.destPort,
	}
	listener.tcpStack.connections[connIden] = conn

	// Send SYN+ACK message
	// TODO: update window size
	windowSize := uint16(0)
	err := conn.sendMsg(make([]byte, 0), conn.startSendSeqNum, conn.nextRecvSeqNum,
		header.TCPFlagSyn|header.TCPFlagAck, windowSize)
	if err != nil {
		return nil, err
	}

	// Wait for ACK message
	for {
		tcpMsg := <-conn.packetChan
		if tcpMsg.header.Flags == header.TCPFlagAck {
			// TODO verify received ACK num
			break
		}
	}
	conn.state = ESTABLISHED

	return conn, nil
}

func (stack *TCPListener) Close() error {
	return nil
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPConn

func (stack *TCPStack) Connect(addr netip.Addr, port uint16) (*TCPConn, error) {
	var connIden = connIden{
		srcIP:    stack.srcIP,
		destIP:   addr,
		destPort: port,
	}
	for {
		connIden.srcPort = minPortNum + uint16(rand.Intn(int(maxPortNum-minPortNum+1)))
		if _, exists := stack.connections[connIden]; !exists {
			break
		}
	}

	conn := &TCPConn{
		tcpStack:        stack,
		srcPort:         connIden.srcPort,
		destAddr:        addr,
		destPort:        port,
		startSendSeqNum: uint32(rand.Intn(int(maxSeqNum))),
		state:           CLOSED,
		packetChan:      make(chan tcpMsg),
		id:              currSocketID,
	}
	currSocketID++
	stack.connections[connIden] = conn

	// Send SYN message
	// TODO: update with window size
	windowSize := uint16(0)
	err := conn.sendMsg(make([]byte, 0), conn.startSendSeqNum, 0, header.TCPFlagSyn, windowSize)
	if err != nil {
		return nil, err
	}
	conn.state = SYN_SENT

	// Wait for SYN+ACK message, retrying upon timing out
	for {
		// TODO: implement time out and resending using select
		tcpMsg := <-conn.packetChan
		// Check flags; drop packet if not SYN+ACK response
		if tcpMsg.header.Flags == header.TCPFlagSyn|header.TCPFlagAck {
			conn.nextSendSeqNum = tcpMsg.header.AckNum
			conn.startRecvSeqNum = tcpMsg.header.SeqNum
			conn.nextRecvSeqNum = conn.startRecvSeqNum + 1
			break
		}
	}
	conn.state = ESTABLISHED

	// Send ACK message
	err = conn.sendMsg(make([]byte, 0), 0, conn.nextRecvSeqNum, header.TCPFlagAck, windowSize)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func (stack *TCPConn) Close() error {
	return nil
}

func (stack *TCPStack) PrintSockets() {
	for _, socket := range stack.connections {
		if conn, ok := socket.(*TCPConn); ok {
			fmt.Printf("%d\t%v %d   %v %d\t%s\n", conn.id, conn.tcpStack.srcIP, conn.srcPort, conn.destAddr, conn.destPort, printStatus(conn.state))
		} else if listener, ok := socket.(*TCPListener); ok {
			fmt.Printf("%d\t0.0.0.0\t%d\t0.0.0.0\t0\t%s\n", listener.id, listener.listenPort, printStatus(listener.state))
		}
	}
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// Creates a handler for receiving TCP protocol packets
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func(ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := parseTCPHeader(ipMsg)
		tcpPayload := ipMsg[TcpHeaderLen:]

		listenIden := connIden{srcPort: tcpHeader.DstPort}
		connIden := connIden{
			srcIP:    dst,
			srcPort:  tcpHeader.DstPort,
			destIP:   src,
			destPort: tcpHeader.SrcPort,
		}
		if socket, exists := tcpStack.connections[connIden]; exists {
			if conn, ok := socket.(*TCPConn); ok {
				if conn.destAddr != src && conn.destPort != tcpHeader.SrcPort {
					fmt.Fprintf(
						os.Stderr,
						"Error: received TCP packet for port %d from %s:%d, but socket is connected to %s:%d",
						tcpHeader.DstPort, src.String(), tcpHeader.SrcPort, conn.destAddr.String(), conn.destPort,
					)
				} else {
					conn.packetChan <- tcpMsg{
						srcAddr: src,
						header:  tcpHeader,
						payload: tcpPayload,
					} // send received message to connection
				}
			}
		} else if socket, exists := tcpStack.connections[listenIden]; exists {
			if listener, ok := socket.(*TCPListener); ok {
				listener.packetChan <- tcpMsg{
					srcAddr: src,
					header:  tcpHeader,
					payload: tcpPayload,
				} // send received message to listener
			}
		} else {
			fmt.Fprintf(os.Stderr, "Error: received packet for no known socket, dropping...\n")
		}
	}
}

// Sends a TCP packet with the given header items and message to the given destination IP address
// Determines and sets the header's checksum before sending
func (conn *TCPConn) sendMsg(msg []byte, seqNum uint32, ackNum uint32,
	flags uint8, windowSize uint16) error {
	tcpHeader := &header.TCPFields{
		SrcPort:    conn.srcPort,
		DstPort:    conn.destPort,
		SeqNum:     seqNum,
		AckNum:     ackNum,
		DataOffset: TcpHeaderLen,
		Flags:      flags,
		WindowSize: windowSize,
	}
	tcpHeader.Checksum = computeTCPChecksum(tcpHeader, conn.tcpStack.srcIP, conn.destAddr, msg)
	headerBytes := header.TCP(make([]byte, TcpHeaderLen))
	headerBytes.Encode(tcpHeader)
	return conn.tcpStack.ipStack.Send(conn.destAddr, TCPProtocolNumber, append(headerBytes, msg...))
}

func printStatus(status int) string {
	switch status {
	case CLOSED:
		return "CLOSED"
	case LISTEN:
		return "LISTEN"
	case SYN_SENT:
		return "SYN_SENT"
	case SYN_RECEIVED:
		return "SYN_RECEIVED"
	case ESTABLISHED:
		return "ESTABLISHED"
	default:
		return "UNKNOWN"
	}
}
