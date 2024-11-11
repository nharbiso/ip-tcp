package tcpstack

import (
	"fmt"
	"ip/pkg/ipstack"
	"net/netip"
	"os"
	"slices"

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

	bufferSize uint16 = ^uint16(0)
)

type TCPStack struct {
	ipStack     	*ipstack.IPStack
	srcIP       	netip.Addr
	listeners 		map[uint16]*TCPListener
	conns 			map[connIden]*TCPConn
	currSocketID 	uint
}

type connIden struct {
	srcIP    netip.Addr
	srcPort  uint16
	destIP   netip.Addr
	destPort uint16
}

type TCPListener struct {
	// Identifying metadata
	tcpStack   *TCPStack
	id uint
	state int
	listenPort uint16

	// Channels for notifying blocking methods
	establishedChan chan struct {*TCPConn; error}
}

type TCPConn struct {
	tcpStack *TCPStack
	id uint
	state int
	srcPort  uint16
	destAddr netip.Addr
	destPort uint16

	// Channels for notifying blocking methods
	establishedChan chan error

	// Sending buffer and metadata
	sendBuffer []byte

	// Receiving buffer and metadata
	recvBuffer []byte

	startSendSeqNum uint32
	nextSendSeqNum  uint32
	startRecvSeqNum uint32
	nextRecvSeqNum  uint32
}

// -----------------------------------------------------------------------------
// Public API functions to be accessed by a host/router

// Initializes an TCP stack using an underlying IP stack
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
		ipStack:     	ipStack,
		srcIP:      	sourceIP,
		listeners: 		make(map[uint16]*TCPListener),
		conns: 			make(map[connIden]*TCPConn),
		currSocketID: 	0,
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
		id:         stack.currSocketID,
		establishedChan: make(chan struct {*TCPConn; error}),
	}
	stack.currSocketID++
	stack.listeners[port] = listener
	fmt.Printf("Created listen socket with ID %d\n", listener.id)
	return listener, nil
}

func (listener *TCPListener) Accept() (*TCPConn, error) {
	pair := <- listener.establishedChan
	fmt.Printf("New connection on socket %d => created new socket %d\n", 
			   listener.id, pair.TCPConn.id)
	return pair.TCPConn, pair.error
}

func (stack *TCPListener) Close() error {
	return nil
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPConn

func (stack *TCPStack) Connect(addr netip.Addr, port uint16) (*TCPConn, error) {
	// Find random source port for connection
	var newConnIden = connIden{
		srcIP:    stack.srcIP,
		destIP:   addr,
		destPort: port,
	}
	for {
		newConnIden.srcPort = minPortNum + uint16(rand.Intn(int(maxPortNum-minPortNum+1)))
		if _, exists := stack.conns[newConnIden]; !exists {
			break
		}
	}

	conn := &TCPConn{
		tcpStack:        stack,
		id:              stack.currSocketID,
		state:           CLOSED,
		srcPort:         newConnIden.srcPort,
		destAddr:        addr,
		destPort:        port,
		establishedChan: make(chan error),
		sendBuffer: 	 make([]byte, bufferSize),
		recvBuffer: 	 make([]byte, bufferSize),
		startSendSeqNum: uint32(rand.Intn(int(maxSeqNum))),
	}
	stack.currSocketID++
	stack.conns[newConnIden] = conn

	// Send SYN message
	// TODO: retry?
	err := conn.sendMsg(make([]byte, 0), conn.startSendSeqNum, 0, header.TCPFlagSyn)
	if err != nil {
		return nil, err
	}
	conn.state = SYN_SENT

	// Wait until connection has been established (received SYN+ACK, sent back ACK)
	// TODO: retrying upon timing out
	err = <- conn.establishedChan
	if err != nil {
		return nil, err
	}
	fmt.Printf("Created new socket with ID %d\n", conn.id)
	return conn, nil
}

func (stack *TCPConn) Close() error {
	return nil
}

type socketData struct {
	srcAddr netip.Addr
	srcPort uint16
	destAddr netip.Addr
	destPort uint16
	statusStr string
}

func (stack *TCPStack) PrintSockets() {
	// Make map from sockets IDs to connection metadata
	ids := make([]uint, 0, len(stack.conns) + len(stack.listeners))
	sockets := make(map[uint]socketData)
    for _, conn := range stack.conns {
        ids = append(ids, conn.id)
		sockets[conn.id] = socketData{
			srcAddr: conn.tcpStack.srcIP,
			srcPort: conn.srcPort,
			destAddr: conn.destAddr,
			destPort: conn.destPort,
			statusStr: getStatusStr(conn.state),
		}
    }
	zeroAddr, _ := netip.ParseAddr("0.0.0.0")
	for _, listener := range stack.listeners {
		ids = append(ids, listener.id)
		sockets[listener.id] = socketData{
			srcAddr: zeroAddr,
			srcPort: listener.listenPort,
			destAddr: zeroAddr,
			destPort: 0,
			statusStr: getStatusStr(listener.state),
		}
	}

	// Iterate through and print map by sorted socket ID
	slices.Sort(ids)
	fmt.Printf("%3s %-11s %-5s %-11s %-5s %12s\n", 
			   "SID", "LAddr", "LPort", "RAddr", "RPort", "State")
	for _, id := range ids {
        fmt.Printf(
			"%-3d %-11v %-5d %-11v %-5d %12s\n", 
			id, sockets[id].srcAddr, sockets[id].srcPort, sockets[id].destAddr, 
			sockets[id].destPort, sockets[id].statusStr,
		)
    }
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// Creates a handler for receiving TCP protocol packets
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func(ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := parseTCPHeader(ipMsg)
		// tcpPayload := ipMsg[TcpHeaderLen:]

		msgConnIden := connIden{
			srcIP:    dst,
			srcPort:  tcpHeader.DstPort,
			destIP:   src,
			destPort: tcpHeader.SrcPort,
		}
		if conn, exists := tcpStack.conns[msgConnIden]; exists {
			if conn.destAddr != src && conn.destPort != tcpHeader.SrcPort {
				fmt.Fprintf(
					os.Stderr,
					"Error: received TCP packet for port %d from %s:%d, but socket is connected to %s:%d",
					tcpHeader.DstPort, src.String(), tcpHeader.SrcPort, conn.destAddr.String(), conn.destPort,
				)
				return
			}

			// Based on state of connection, determine how to handle packet
			switch(conn.state) {
			case CLOSED:
				// drop packet
			case SYN_RECEIVED:
				// establish connection upon receiving ACK, otherwise drop packet
				if tcpHeader.Flags == header.TCPFlagAck {
					// TODO verify received ACK num
					if listener, exists := tcpStack.listeners[tcpHeader.DstPort]; exists {
						listener.establishedChan <- struct {*TCPConn; error}{conn, nil}
					}
					conn.state = ESTABLISHED
				}
			case SYN_SENT:
				// establish connection upon receiving SYN+ACK, otherwise drop packet
				if tcpHeader.Flags == header.TCPFlagSyn | header.TCPFlagAck {
					conn.nextSendSeqNum = tcpHeader.AckNum
					conn.startRecvSeqNum = tcpHeader.SeqNum
					conn.nextRecvSeqNum = conn.startRecvSeqNum + 1
					conn.state = ESTABLISHED

					// send ACK message back
					err := conn.sendMsg(make([]byte, 0), conn.nextSendSeqNum, conn.nextRecvSeqNum, header.TCPFlagAck)
					if err != nil {
						conn.establishedChan <- err
					} else {
						conn.establishedChan <- nil
					}
				}
			}
		} else if listener, exists := tcpStack.listeners[tcpHeader.DstPort]; exists {
			if tcpHeader.Flags == header.TCPFlagSyn {
				// listener received SYN! try to establish new connection
				startSeqNum := uint32(rand.Intn(int(maxSeqNum)))
				newConn := &TCPConn{
					tcpStack:        listener.tcpStack,
					id:              listener.tcpStack.currSocketID,
					state:           SYN_RECEIVED,
					srcPort:         listener.listenPort,
					destAddr: 		 src,
					destPort: 		 tcpHeader.SrcPort,
					establishedChan: make(chan error),
					sendBuffer:		 make([]byte, bufferSize),
					recvBuffer: 	 make([]byte, bufferSize),
					startSendSeqNum: startSeqNum,
					nextSendSeqNum:  startSeqNum + 1,
					startRecvSeqNum: tcpHeader.SeqNum,
					nextRecvSeqNum:  tcpHeader.SeqNum + 1,
				}
				listener.tcpStack.currSocketID++

				listener.tcpStack.conns[connIden{
					srcIP:    listener.tcpStack.srcIP,
					srcPort:  newConn.srcPort,
					destIP:   newConn.destAddr,
					destPort: newConn.destPort,
				}] = newConn
				
				// Send back SYN+ACK message
				err := newConn.sendMsg(
					make([]byte, 0), 
					newConn.startSendSeqNum, 
					newConn.nextRecvSeqNum, 
					header.TCPFlagSyn | header.TCPFlagAck,
				)
				if err != nil {
					// TODO: retry?
					listener.establishedChan <- struct {*TCPConn; error}{nil, err}
				}
			} // if listener did not receive SYN, drop packet
		} else {
			fmt.Fprintf(os.Stderr, "Error: received packet for no known socket, dropping...\n")
		}
	}
}

// Sends a TCP packet with the given header items and message to the given destination IP address
// Determines and sets the header's checksum before sending
func (conn *TCPConn) sendMsg(msg []byte, seqNum uint32, ackNum uint32, flags uint8) error {
	tcpHeader := &header.TCPFields{
		SrcPort:    conn.srcPort,
		DstPort:    conn.destPort,
		SeqNum:     seqNum,
		AckNum:     ackNum,
		DataOffset: TcpHeaderLen,
		Flags:      flags,
		WindowSize: 0, // TODO: get window size from metadata about receive buffer
	}
	tcpHeader.Checksum = computeTCPChecksum(tcpHeader, conn.tcpStack.srcIP, conn.destAddr, msg)
	headerBytes := header.TCP(make([]byte, TcpHeaderLen))
	headerBytes.Encode(tcpHeader)
	return conn.tcpStack.ipStack.Send(conn.destAddr, TCPProtocolNumber, append(headerBytes, msg...))
}

func getStatusStr(status int) string {
	switch status {
	case CLOSED:
		return "CLOSED"
	case LISTEN:
		return "LISTEN"
	case SYN_SENT:
		return "SYN SENT"
	case SYN_RECEIVED:
		return "SYN RECEIVED"
	case ESTABLISHED:
		return "ESTABLISHED"
	default:
		return "UNKNOWN"
	}
}
