package tcpstack

import (
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	"net/netip"
)

// -----------------------------------------------------------------------------
// Custom types representing the TCP stack

const (
	CLOSED = iota
	LISTEN
	SYN_SENT
	SYN_RECEIVED
	ESTABLISHED
)

const TCPProtocolNumber = 6

type TCPStack struct {
	ipStack *ipstack.IPStack
	connections map[uint16]Socket // maps from source port to socket
}

type Socket interface {
	Close() error
}

type TCPListener struct {
	listenPort uint16
	state int
	packetChan chan []byte
}

type TCPConn struct {
	srcAddr netip.Addr
	srcPort uint16
	destAddr netip.Addr
	destPort uint16
	state int
	
	packetChan chan []byte
}

// -----------------------------------------------------------------------------
// Public API functions to be accessed by a host/router

// Initializes an TCP stack based on a parsed configuration file
func InitTCPStack(config *lnxconfig.IPConfig) (*TCPStack, error) {
	ipStack, err := ipstack.InitIPStack(config)
	if err != nil {
		return nil, err
	}

	tcpStack := &TCPStack{
		ipStack: ipStack,
		connections: make(map[uint16]Socket),
	}
	ipStack.RegisterRecvHandler(TCPProtocolNumber, getTCPHandler(tcpStack))
	return tcpStack, nil
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPListener

func (stack *TCPStack) Listen(port uint16) (*TCPListener, error) {
	listener := &TCPListener{
		port: port,
		state: LISTEN,
	}
	stack.connections[port] = listener
	return listener, nil
}

func (stack *TCPListener) Accept() (*TCPListener, error) {
	return nil, nil
}

func (stack *TCPListener) Close() error {
	return nil
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPConn

func (stack *TCPStack) Connect(addr netip.Addr, port uint16) (*TCPConn, error) {
	return nil, nil
}

func (stack *TCPConn) Close() error {
	return nil
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// A handler for TCP protocol packets
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func (ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := ParseTCPHeader(ipMsg)
		tcpMsg := ipMsg[TcpHeaderLen:]
	}
}