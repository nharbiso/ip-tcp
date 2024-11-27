package tcpstack

import (
	"fmt"
	"io"
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	"log"
	"math"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"math/rand"

	"github.com/google/netstack/tcpip/header"
)

var loggingEnabled bool = false

type Logger struct {
	enabled bool
	logger  *log.Logger
}

var logger *Logger = &Logger{
	enabled: loggingEnabled,
	logger:  log.New(os.Stdout, "", 0),
}

func (l *Logger) Println(v ...interface{}) {
	if l.enabled {
		l.logger.Println(v...)
	}
}

func (l *Logger) Printf(format string, v ...interface{}) {
	if l.enabled {
		l.logger.Printf(format, v...)
	}
}

// -----------------------------------------------------------------------------
// Custom types representing the TCP stack

// TCP connection states
const (
	CLOSED = iota
	LISTEN
	SYN_SENT
	SYN_RECEIVED
	ESTABLISHED
	FIN_WAIT1
	FIN_WAIT2
	CLOSE_WAIT
	CLOSING
	LAST_ACK
	TIME_WAIT
)

// Other related constants
const (
	TCPProtocolNumber = 6

	minPortNum uint16 = 20000
	maxPortNum uint16 = ^uint16(0)
	maxSeqNum  uint32 = ^uint32(0)

	bufferSize     uint = uint(^uint16(0))
	maxPayloadSize      = 1380 - TcpHeaderLen

	// Retransmission constants (per RFC6298)
	alpha       = 0.125
	beta        = 0.25
	maxAttempts = 5
	MSL         = 60 // seconds
)

type Socket interface {
	Close() error
}

type TCPStack struct {
	ipStack        *ipstack.IPStack        // the underlying IP stack
	srcIP          netip.Addr              // the host's IP
	listeners      map[uint16]*TCPListener // map of ports to TCPListeners
	listenersMutex *sync.RWMutex           // mutex for TCPListeners map
	conns          map[connIden]*TCPConn   // map containing all TCPConns
	connsMutex     *sync.RWMutex           // mutex for TCPConns map
	nextSocketID   uint                    // ID of the next created socket

	RTOMin 		   float64		   		   // min RTO (milliseconds)
	RTOMax		   float64		   		   // max RTO (milliseconds)
}

// Struct representing the identifying information of a connection
type connIden struct {
	srcIP    netip.Addr // the source (host) IP of the connection
	srcPort  uint16     // the source (host) port of the connection
	destIP   netip.Addr // the destination IP of the connection
	destPort uint16     // the destination port of the connection
}

type TCPListener struct {
	// State-based metadata
	tcpStack   *TCPStack // the underlying TCP stack
	ID         uint      // the ID of the socket
	state      int       // the current state of the listener (e.g. LISTEN)
	listenPort uint16    // the port of the socket

	establishedChan chan struct {
		*TCPConn
		error
	} // channel for notifying Accept() that connection was established
}

type TCPConn struct {
	// State-based metadata
	tcpStack   *TCPStack     // the underlying TCP stack
	ID         uint          // the ID of the socket
	state      int           // the current state of the connection (e.g. SYN_RECEIVED)
	stateMutex *sync.RWMutex // mutex for modifying state
	srcPort    uint16        // the source (host) port of the connection
	destAddr   netip.Addr    // the destination IP of the connection
	destPort   uint16        // the destination port of the connection

	// Channels for notifying blocking methods
	establishedChan chan error // channel for notifying Connect() that connection was established
	zwpChan         chan bool  // channel for notifying zwp-ing send that window is open

	// Sending buffer and metadata
	sendMutex   *sync.Mutex // for modifying fields related to sending in thread-safe manner
	sendBuffer  []byte      // buffer of data written/to be sent
	sendUnacked uint        // index of oldest unacked data
	sendNext    uint        // index of start of data yet to be sent out
	sendLBW     uint        // last byte written by host (index to start writing data to be sent)
	writeFull   bool        // flag to determine ability to write data (if LBW == UNA)
	sendEmpty   bool        // flag to determine ability to send data (if NXT == LBW)
	toSendCond  *sync.Cond  // for notifying when there is data to send
	ackedCond   *sync.Cond  // for notifying when data was ACKed (UNA was advanced)
	recvrWindow uint        // currently advertised window by receiver
	sendFin     bool        // whether to send a FIN (close initiated)

	startSeqNum uint32 // starting sending sequence number
	currSeqNum  uint32 // the sequence number of the next byte to be sent (NXT in send buffer)

	// Receiving buffer and metadata
	recvMutex     *sync.Mutex    // for modifying fields related to sending in a thread-safe manner
	recvBuffer    []byte         // buffer of data received/to be read
	recvLBR       uint           // last byte read by host (index to start reading data from)
	recvNext      uint           // next byte to receive (preceded by all *consecutively* received segments)
	readEmpty     bool           // flag to determine if buffer is empty or not when LBR == NXT
	canReadCond   *sync.Cond     // for notifying when there is data to read from the buffer
	earlyArrivals []earlyArrival // early arrivals, segments past LBR
	recvFin       bool           // whether or not FIN was received (received close request)
	recvFinSeqNum uint32         // the sequence number of the received FIN

	startAckNum uint32 // starting receiving sequence number
	currAckNum  uint32 // the sequence number of the next byte to be received (NXT in receive buffer)

	timeWaitTimer *time.Timer // timer to close in TIME_WAIT state

	// Retransmission metadata
	retransmissionQueue []*retransmission 	// queue of msgs to be retransmitted
	retransMutex		*sync.RWMutex		// mutex for retranmission queue
	rto                 time.Duration	  	// retransmission timeout
	srtt                float64       		// smoothed round trip time
	rttvar				float64				// used in RTO calculation
	rtoUpdated  		chan bool  			// channel to signal segment ACKed, RTO updated
}

// Struct representing a segment that has yet to be ACKed
type retransmission struct {
	segment  []byte // TODO: use buffer start/end and flag if empty msg (not in buffer)
	attempts uint
	timeSent time.Time
	seqNum   uint32 // sequence number of this segment to be retransmitted
	flags    uint8  // flags of this segment to be retransmitted
}

// Struct representing an early arrival earlyArrival read into the receive buffer
type earlyArrival struct {
	start uint // index in buffer of start (inclusive)
	end   uint // index in buffer of end (exclusive)
}

// -----------------------------------------------------------------------------
// Public API functions to be accessed by a host/router

// Initializes an TCP stack using an underlying IP stack
func InitTCPStack(ipStack *ipstack.IPStack, config *lnxconfig.IPConfig) (*TCPStack, error) {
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
		ipStack:        ipStack,
		srcIP:          sourceIP,
		listeners:      make(map[uint16]*TCPListener),
		listenersMutex: &sync.RWMutex{},
		conns:          make(map[connIden]*TCPConn),
		connsMutex:     &sync.RWMutex{},
		nextSocketID:   0,
		RTOMin:         config.TcpRtoMin.Seconds() * 1000,
		RTOMax:         config.TcpRtoMax.Seconds() * 1000,
	}
	ipStack.RegisterRecvHandler(TCPProtocolNumber, getTCPHandler(tcpStack))
	return tcpStack, nil
}

type socketData struct {
	srcAddr   string
	srcPort   uint16
	destAddr  string
	destPort  uint16
	statusStr string
}

func (stack *TCPStack) PrintSockets() {
	// Make map from sockets IDs to connection metadata
	stack.connsMutex.RLock()
	stack.listenersMutex.RLock()
	ids := make([]uint, 0, len(stack.conns)+len(stack.listeners))
	sockets := make(map[uint]socketData)
	for _, conn := range stack.conns {
		ids = append(ids, conn.ID)
		conn.stateMutex.RLock()
		sockets[conn.ID] = socketData{
			srcAddr:   conn.tcpStack.srcIP.String(),
			srcPort:   conn.srcPort,
			destAddr:  conn.destAddr.String(),
			destPort:  conn.destPort,
			statusStr: getStatusStr(conn.state),
		}
		conn.stateMutex.RUnlock()
	}
	for _, listener := range stack.listeners {
		ids = append(ids, listener.ID)
		sockets[listener.ID] = socketData{
			srcAddr:   "0.0.0.0",
			srcPort:   listener.listenPort,
			destAddr:  "0.0.0.0",
			destPort:  0,
			statusStr: getStatusStr(listener.state),
		}
	}
	stack.connsMutex.RUnlock()
	stack.listenersMutex.RUnlock()

	// Iterate through and print map by sorted socket ID
	slices.Sort(ids)
	fmt.Printf("%3s %-11s %-5s %-11s %-5s %12s\n",
		"SID", "LAddr", "LPort", "RAddr", "RPort", "State")
	for _, id := range ids {
		fmt.Printf(
			"%-3d %-11s %-5d %-11s %-5d %12s\n",
			id, sockets[id].srcAddr, sockets[id].srcPort, sockets[id].destAddr,
			sockets[id].destPort, sockets[id].statusStr,
		)
	}
}

// -----------------------------------------------------------------------------
// Public API functions for a TCPListener

func (stack *TCPStack) Listen(port uint16) (*TCPListener, error) {
	stack.listenersMutex.Lock()
	if _, exists := stack.listeners[port]; exists {
		stack.listenersMutex.Unlock()
		return nil, fmt.Errorf("listener already exists")
	}
	listener := &TCPListener{
		tcpStack:   stack,
		listenPort: port,
		state:      LISTEN,
		ID:         stack.nextSocketID,
		establishedChan: make(chan struct {
			*TCPConn
			error
		}),
	}
	stack.nextSocketID++
	stack.listeners[port] = listener
	stack.listenersMutex.Unlock()
	return listener, nil
}

func (listener *TCPListener) Accept() (*TCPConn, error) {
	pair, ok := <-listener.establishedChan
	if !ok {
		return nil, fmt.Errorf("closing")
	}
	return pair.TCPConn, pair.error
}

func (listener *TCPListener) Close() error {
	listener.state = CLOSED
	listener.tcpStack.listenersMutex.Lock()
	delete(listener.tcpStack.listeners, listener.listenPort)
	listener.tcpStack.listenersMutex.Unlock()
	close(listener.establishedChan) // notify any Accepts that listener is closed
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
	stack.connsMutex.Lock()
	stack.listenersMutex.RLock()
	for {
		newConnIden.srcPort = minPortNum + uint16(rand.Intn(int(maxPortNum-minPortNum+1)))
		_, connExists := stack.conns[newConnIden]
		_, listenerExists := stack.listeners[newConnIden.srcPort]
		if !connExists && !listenerExists {
			break
		}
	}
	stack.listenersMutex.RUnlock()

	startSendSeqNum := uint32(rand.Intn(int(maxSeqNum)))
	newConn := stack.createTCPConn(newConnIden.srcPort, addr, port, startSendSeqNum, 0)
	stack.conns[newConnIden] = newConn
	stack.connsMutex.Unlock()

	// Send SYN message
	newConn.stateMutex.Lock()
	err := newConn.sendMsg(make([]byte, 0), startSendSeqNum, header.TCPFlagSyn, true)
	if err != nil {
		return nil, err
	}
	newConn.currSeqNum++ // NXT is set to ISS + 1
	newConn.state = SYN_SENT
	newConn.stateMutex.Unlock()

	// Start retransmission handling
	go newConn.handleRetransmission()

	// Wait until connection has been established (received SYN+ACK, sent back ACK)
	err = <-newConn.establishedChan
	if err != nil {
		return nil, err
	}

	return newConn, nil
}

func (conn *TCPConn) Read(buf []byte) (int, error) {
	conn.stateMutex.RLock()
	if conn.state == CLOSED {
		conn.stateMutex.RUnlock()
		return 0, fmt.Errorf("connection does not exist")
	}
	if conn.state == CLOSING || conn.state == LAST_ACK || conn.state == TIME_WAIT {
		conn.stateMutex.RUnlock()
		return 0, io.EOF
	}
	conn.stateMutex.RUnlock()

	if len(buf) == 0 {
		return 0, nil
	}

	conn.recvMutex.Lock()
	defer conn.recvMutex.Unlock()
	for conn.readEmpty && conn.state != CLOSE_WAIT && conn.state != CLOSING && 
		conn.state != LAST_ACK && conn.state != TIME_WAIT && conn.state != CLOSED {
		conn.canReadCond.Wait() // block until there is data to be read or received FIN
	}
	if conn.readEmpty { // if empty, we received a FIN - no more data to read
		return 0, io.EOF
	}

	// Read whatever data we currently have available
	numRead := len(buf)
	for i := 0; i < len(buf); i++ {
		buf[i] = conn.recvBuffer[conn.recvLBR]
		conn.recvLBR = (conn.recvLBR + 1) % bufferSize
		if conn.recvLBR == conn.recvNext { // receive buffer is now empty
			conn.readEmpty = true
			numRead = i + 1
			break
		}
	}
	return numRead, nil
}

func (conn *TCPConn) Write(data []byte) (int, error) {
	conn.stateMutex.RLock()
	if conn.state == CLOSED {
		conn.stateMutex.RUnlock()
		return 0, fmt.Errorf("connection does not exist")
	}
	if conn.state == FIN_WAIT1 || conn.state == FIN_WAIT2 ||
		conn.state == CLOSING || conn.state == LAST_ACK || conn.state == TIME_WAIT {
		conn.stateMutex.RUnlock()
		return 0, io.EOF
	}
	conn.stateMutex.RUnlock()
	if len(data) == 0 {
		return 0, nil
	}

	conn.sendMutex.Lock()
	defer conn.sendMutex.Unlock()
	for i := 0; i < len(data); i++ {
		for conn.writeFull && conn.state != CLOSED {
			conn.ackedCond.Wait() // block until data can be written
		}

		// If unblocked and connection closed in meanwhile, return bytes written + EOF
		conn.stateMutex.RLock()
		if conn.state == FIN_WAIT1 || conn.state == FIN_WAIT2 || conn.state == CLOSING ||
			conn.state == LAST_ACK || conn.state == TIME_WAIT || conn.state == CLOSED {
			conn.stateMutex.RUnlock()
			return i, io.EOF
		}
		conn.stateMutex.RUnlock()

		conn.sendBuffer[conn.sendLBW] = data[i]
		conn.sendLBW = (conn.sendLBW + 1) % bufferSize
		if conn.sendLBW == conn.sendUnacked { // filled space in buffer reserved for sending
			conn.writeFull = true
			if conn.sendEmpty {
				conn.sendEmpty = false
				conn.toSendCond.Signal()
			}
		}
	}
	if conn.sendEmpty {
		// if data to send was previously empty, signal go routine that more data can be sent now
		conn.sendEmpty = false
		conn.toSendCond.Signal()
	}
	return len(data), nil
}

func (conn *TCPConn) Close() error {
	conn.stateMutex.RLock()
	if conn.state == CLOSED {
		conn.stateMutex.RUnlock()
		return fmt.Errorf("connection does not exist")
	} else if conn.state == SYN_SENT || conn.state == SYN_RECEIVED {
		// impossible state; host can only access a TCPConn once it is
		// established and then returned by Accept()/Connect()
		conn.stateMutex.RUnlock()
		conn.lockCloseAndCleanUp()
		return nil
	} else if conn.state == FIN_WAIT1 || conn.state == FIN_WAIT2 ||
		conn.state == CLOSING || conn.state == LAST_ACK ||
		conn.state == TIME_WAIT {
		conn.stateMutex.RUnlock()
		return fmt.Errorf("connection closing")
	}
	// Now either in ESTABLISHED or CLOSE-WAIT state
	conn.stateMutex.RUnlock()

	// Notify sender that FIN segment needs to be sent
	conn.sendFin = true
	conn.toSendCond.Signal()
	return nil
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// Creates a handler for receiving TCP protocol packets; handles packets according
// to the TCP state machine
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func(ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := parseTCPHeader(ipMsg)
		// TODO: verify TCP checksum

		tcpStack.connsMutex.RLock()
		conn, connExists := tcpStack.conns[connIden{
			srcIP:    dst,
			srcPort:  tcpHeader.DstPort,
			destIP:   src,
			destPort: tcpHeader.SrcPort,
		}]
		tcpStack.connsMutex.RUnlock()

		tcpStack.listenersMutex.RLock()
		listener, listenerExists := tcpStack.listeners[tcpHeader.DstPort]
		tcpStack.listenersMutex.RUnlock()

		if connExists {
			conn.sendMutex.Lock()
			conn.recvMutex.Lock()
			conn.stateMutex.Lock()
			defer conn.sendMutex.Unlock()
			defer conn.recvMutex.Unlock()
			defer conn.stateMutex.Unlock()

			// Update window size appropriately
			newWinSize := uint(tcpHeader.WindowSize)
			if newWinSize != conn.recvrWindow {
				logger.Printf("New window size: %d, old: %d, state: %s\n", newWinSize, conn.recvrWindow, getStatusStr(conn.state))
				conn.ackedCond.Broadcast()
				for len(conn.zwpChan) > 0 {
					<-conn.zwpChan // drain channel if wasn't in ZWP state
				} 
				conn.zwpChan <- true
			}
			conn.recvrWindow = newWinSize

			// Based on flags set and state of connection, determine how to handle packet
			switch conn.state {
			case CLOSED:
				// drop packet, though check for RST
				if tcpHeader.Flags&header.TCPFlagRst == 0 {
					// packet did not have RST set, send RST back
					sendSeqNum := uint32(0)
					if tcpHeader.Flags&header.TCPFlagAck != 0 {
						sendSeqNum = tcpHeader.AckNum
					}
					conn.sendMsg(make([]byte, 0), sendSeqNum, header.TCPFlagRst, false)
				}
				return
			case SYN_SENT:
				// if ACK flag set, verify it's correctness
				if tcpHeader.Flags&header.TCPFlagAck != 0 && tcpHeader.AckNum != conn.currSeqNum{
					// ACK number was invalid, send back RST
					if tcpHeader.Flags&header.TCPFlagRst == 0 {
						conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagRst, false)
					}
					return
				}
				// if RST flag set, reset connection as needed
				if tcpHeader.Flags&header.TCPFlagRst != 0 {
					if tcpHeader.Flags&header.TCPFlagAck != 0 {
						conn.closeAndCleanUp()
					}
					return
				}
				// if SYN flag set, establish connection
				if tcpHeader.Flags&header.TCPFlagSyn != 0 {
					conn.startAckNum = tcpHeader.SeqNum
					conn.currAckNum = tcpHeader.SeqNum + 1
					conn.removeRetransmissions(tcpHeader.AckNum)
					if tcpHeader.Flags&header.TCPFlagAck != 0 && tcpHeader.AckNum == conn.currSeqNum { // SYN was acked
						conn.state = ESTABLISHED
						go conn.sendData()

						// send ACK message back
						err := conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
						if err != nil {
							conn.establishedChan <- err
						} else {
							conn.establishedChan <- nil
						}
					}
				}
				return
			}

			// For other states, examine by flag first, and then by state
			// First check validity of segment
			tcpPayload := ipMsg[TcpHeaderLen:]
			recvWinSize := uint32(conn.getWindowSize())
			segmentValid := (len(tcpPayload) == 0 &&
				((recvWinSize == 0 && tcpHeader.SeqNum == conn.currAckNum) ||
					(recvWinSize > 0 && tcpHeader.SeqNum-conn.currAckNum < recvWinSize))) ||
				(len(tcpPayload) > 0 && recvWinSize > 0 &&
					(tcpHeader.SeqNum-conn.currAckNum < recvWinSize ||
					 tcpHeader.SeqNum+uint32(len(tcpPayload))-1-conn.currAckNum < recvWinSize))
			if !segmentValid {
				// Send back ACK for invalid segment unless RST is set
				if tcpHeader.Flags&header.TCPFlagRst == 0 {
					conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
				}
				return
			}

			// Check for RST flag set
			if tcpHeader.Flags&header.TCPFlagRst != 0 {
				if tcpHeader.SeqNum != conn.currAckNum {
					// send back challenge ACK
					conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
					return
				}
				conn.closeAndCleanUp()
				return
			}

			// Check for SYN flag set
			if tcpHeader.Flags&header.TCPFlagSyn != 0 {
				// send back challenge ACK
				conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
				return
			}

			// Check for ACK flag set
			if tcpHeader.Flags&header.TCPFlagAck == 0 {
				return // drop segment if not set
			} else {
				if conn.state == SYN_RECEIVED {
					// check if SYN was acknowleged
					if 0 < tcpHeader.AckNum-conn.startSeqNum &&
						tcpHeader.AckNum-conn.startSeqNum <= conn.currSeqNum-conn.startSeqNum {
						conn.state = ESTABLISHED

						go conn.sendData()
						tcpStack.listenersMutex.RLock()
						if listener, exists := tcpStack.listeners[tcpHeader.DstPort]; exists {
							listener.establishedChan <- struct {
								*TCPConn
								error
							}{conn, nil}
						}
						tcpStack.listenersMutex.RUnlock()
					} else { // unacceptable ACK, form and send back RST
						conn.sendMsg(make([]byte, 0), tcpHeader.AckNum, header.TCPFlagRst, false)
					}
				}

				if conn.state == ESTABLISHED || conn.state == FIN_WAIT1 ||
				   conn.state == FIN_WAIT2 || conn.state == CLOSE_WAIT ||
				   conn.state == CLOSING {
					// if ACK is for something not sent, send back ACK, drop, and return
					if tcpHeader.AckNum-conn.startSeqNum > conn.currSeqNum-conn.startSeqNum {
						conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
						return
					}

					bytesInFlight := conn.getBytesInFlight()
					bytesAcked := bytesInFlight - uint(conn.currSeqNum-tcpHeader.AckNum)
					// Compare received ACK number with current SEQ number
					if 0 < bytesAcked && bytesAcked <= bytesInFlight { // bytes were ACKed!
						logger.Printf("ACKed %d bytes!\n", bytesAcked)
						conn.sendUnacked = (conn.sendUnacked + bytesAcked) % bufferSize
						conn.writeFull = false
						conn.ackedCond.Broadcast()
					}
				}
				
				// Remove any retransmissions from queue based on ACK
				conn.removeRetransmissions(tcpHeader.AckNum)

				// If ACK was for FIN, enter appropriate succeeding state
				if tcpHeader.AckNum == conn.currSeqNum {
					if conn.state == FIN_WAIT1 {
						conn.state = FIN_WAIT2
					}
					if conn.state == CLOSING {
						conn.state = TIME_WAIT
						// start timer to cleanup
						conn.timeWaitTimer = time.AfterFunc(2*MSL*time.Second, conn.lockCloseAndCleanUp)
					}
					if conn.state == LAST_ACK {
						conn.closeAndCleanUp()
					}
				}
			}

			// Examine payload (based on segment checking earlier, at least part can be placed in buffer)
			if len(tcpPayload) > 0 && (conn.state == ESTABLISHED || conn.state == FIN_WAIT1 || conn.state == FIN_WAIT2) {
				// Find position past NXT where valid part of segment would be in buffer
				payloadOffset := conn.currAckNum - tcpHeader.SeqNum
				if payloadOffset >= uint32(len(tcpPayload)) { // SEQ > curr ACK, fully in window
					payloadOffset = 0
				}
				recvBufOffset := tcpHeader.SeqNum - conn.currAckNum + payloadOffset

				// Read data into the buffer
				startInd := (conn.recvNext + uint(recvBufOffset)) % bufferSize
				currInd := startInd
				for i := uint(payloadOffset); i < uint(len(tcpPayload)); i++ {
					conn.recvBuffer[currInd] = tcpPayload[i]
					currInd = (currInd + 1) % bufferSize
					if currInd == conn.recvLBR {
						break
					}
				}

				if recvBufOffset == 0 { // received data is contiguous with previously received data
					logger.Printf("got continuous packet with rel seq num %d-%d\n", 
						tcpHeader.SeqNum - conn.startAckNum, 
						tcpHeader.SeqNum - conn.startAckNum + uint32(len(tcpPayload)))
					logger.Printf("recv NXT at %d\n", conn.recvNext)
					// Coalesce bytes able to be read with any early arrivals
					maxCoalescedInd := -1
					for i, earlyArrival := range conn.earlyArrivals {
						logger.Printf("continuous packet in buffer from %d-%d, checking with early arrival %d-%d", startInd, currInd, earlyArrival.start, earlyArrival.end)
						if currInd != earlyArrival.start {
							break
						}
						currInd = earlyArrival.end
						maxCoalescedInd = i
					}
					conn.earlyArrivals = conn.earlyArrivals[maxCoalescedInd+1:]

					// Increment ACK number based on number of consecutive bytes now able to be read
					bytesCanRead := diffBufPtrs(startInd, currInd)
					if startInd == currInd { // wrapped around in buffer
						bytesCanRead = bufferSize
					}
					logger.Printf("able to coalesce to ACK %d bytes!", bytesCanRead)
					conn.currAckNum += uint32(bytesCanRead)
					conn.recvNext = (conn.recvNext + bytesCanRead) % bufferSize

					if conn.readEmpty { // if formerly no bytes to be read, now there are some
						conn.readEmpty = false
						conn.canReadCond.Broadcast()
					}
				} else { // not contiguous, add to early arrivals sorted in increasing order
					logger.Printf("got early arrival with rel seq num: %d-%d\n",
						tcpHeader.SeqNum - conn.startAckNum, 
						tcpHeader.SeqNum - conn.startAckNum + uint32(len(tcpPayload)))
					logger.Printf("recv NXT at %d\n", conn.recvNext)
					idx := sort.Search(len(conn.earlyArrivals), func(i int) bool {
						return startInd - conn.recvNext <= conn.earlyArrivals[i].start - conn.recvNext
					})
					logger.Printf("placed in buffer from %d-%d, at index %d\n", startInd, currInd, idx)
					conn.earlyArrivals = append(
						append(conn.earlyArrivals[:idx], earlyArrival{startInd, currInd}),
						conn.earlyArrivals[idx:]...,
					)
				}
				if conn.recvFin && conn.currAckNum == conn.recvFinSeqNum {
					conn.processFin(tcpHeader.AckNum)
					conn.currAckNum++ // acknowledge FIN if received all other data
					conn.canReadCond.Broadcast() // signal to any blocking reads that no more data can be read
				}
				conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false) // send back ACK
			}

			// Check for FIN flag set
			if tcpHeader.Flags&header.TCPFlagFin != 0 {
				conn.recvFin = true
				conn.recvFinSeqNum = tcpHeader.SeqNum

				if conn.currAckNum == conn.recvFinSeqNum {
					// other data already received, can acknowledge FIN now
					conn.processFin(tcpHeader.AckNum)
					conn.currAckNum++
					conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false) // send back ACK
					conn.canReadCond.Broadcast() // signal to any blocking reads that no more data can be read
				}
			}
		} else if listenerExists {
			if tcpHeader.Flags&header.TCPFlagRst != 0 {
				return // incoming RST segment could not possibly be valid
			}
			if tcpHeader.Flags&header.TCPFlagAck != 0 {
				// ACK sent to LISTEN port is bad, send back RST
				tcpStack.createTCPConn(
					listener.listenPort, src, tcpHeader.SrcPort,
					tcpHeader.AckNum, tcpHeader.SeqNum,
				).sendMsg(make([]byte, 0), tcpHeader.AckNum, header.TCPFlagRst, false)
				return
			}
			if tcpHeader.Flags&header.TCPFlagSyn != 0 {
				// listener received SYN, try to establish new connection
				startSeqNum := uint32(rand.Intn(int(maxSeqNum)))
				newConn := tcpStack.createTCPConn(
					listener.listenPort, src, tcpHeader.SrcPort,
					startSeqNum, tcpHeader.SeqNum,
				)
				newConn.currAckNum++
				newConn.state = SYN_RECEIVED
				tcpStack.connsMutex.Lock()
				tcpStack.conns[connIden{
					srcIP:    tcpStack.srcIP,
					srcPort:  newConn.srcPort,
					destIP:   newConn.destAddr,
					destPort: newConn.destPort,
				}] = newConn
				tcpStack.connsMutex.Unlock()

				// Send back SYN+ACK message
				err := newConn.sendMsg(make([]byte, 0), newConn.currSeqNum, header.TCPFlagSyn|header.TCPFlagAck, true)
				if err != nil {
					listener.establishedChan <- struct {
						*TCPConn
						error
					}{nil, err}
				}
				newConn.currSeqNum++ // NXT is set to ISS + 1

				// Start handling retransmissions
				go newConn.handleRetransmission()
			} // otherwise, drop packet
		}
	}
}

// Processes a received FIN once all data before it has been received, using the
// latest packet's ACK number
func (conn *TCPConn) processFin(ackNum uint32) {
	if conn.state == SYN_RECEIVED || conn.state == ESTABLISHED {
		conn.state = CLOSE_WAIT
	}
	if conn.state == FIN_WAIT1 {
		if ackNum == conn.currSeqNum+1 {
			conn.state = TIME_WAIT
			// start timer to cleanup
			conn.timeWaitTimer = time.AfterFunc(2*MSL*time.Second, conn.lockCloseAndCleanUp)
		} else {
			conn.state = CLOSING
		}
	}
	if conn.state == FIN_WAIT2 {
		conn.state = TIME_WAIT
		// start timer to cleanup
		conn.timeWaitTimer = time.AfterFunc(2*MSL*time.Second, conn.lockCloseAndCleanUp)
	}
	if conn.state == TIME_WAIT {
		// restart cleanup timer
		if conn.timeWaitTimer.Stop() {
			conn.timeWaitTimer.Reset(2 * MSL * time.Second)
		}
	}
}

// -------------------------------------------------------------------------------------------------
// Methods for sending (queued) data

// Sends a TCP packet with the given message and flags to the given destination IP address
// Determines and sets the header's checksum before sending
func (conn *TCPConn) sendMsg(msg []byte, seqNum uint32, flags uint8, addToRetransmit bool) error {
	// TODO: take in retransmission struct instead? (maybe renamed to msgData or smth)
	tcpHeader := &header.TCPFields{
		SrcPort:    conn.srcPort,
		DstPort:    conn.destPort,
		SeqNum:     seqNum,
		AckNum:     conn.currAckNum,
		DataOffset: TcpHeaderLen,
		Flags:      flags,
		WindowSize: conn.getWindowSize(),
	}
	tcpHeader.Checksum = computeTCPChecksum(tcpHeader, conn.tcpStack.srcIP, conn.destAddr, msg)
	headerBytes := header.TCP(make([]byte, TcpHeaderLen))
	headerBytes.Encode(tcpHeader)

	if addToRetransmit { // Append to retransmission queue if needed
		conn.retransMutex.Lock()
		conn.retransmissionQueue = append(conn.retransmissionQueue, &retransmission{
			segment:  msg,
			attempts: 1,
			timeSent: time.Now(),
			seqNum:   seqNum,
			flags:    flags,
		})
		conn.retransMutex.Unlock()
	}
	return conn.tcpStack.ipStack.Send(conn.destAddr, TCPProtocolNumber, append(headerBytes, msg...))
}

// Continually checks for and sends data over the TCP connection, launched as a goroutine
// when the connection is established
func (conn *TCPConn) sendData() {
	conn.sendMutex.Lock()
	defer conn.sendMutex.Unlock()
	for {
		// Block until there is data/FIN to send
		for conn.sendEmpty && !conn.sendFin && conn.state != CLOSED {
			conn.toSendCond.Wait()
		}
		if conn.state == CLOSED {
			return
		}

		// If receiver window is 0 but have bytes to send, start ZWP
		if conn.recvrWindow == 0 {
			logger.Println("ZWP before blocking until in window")
			conn.handleZWP()
			// If probe byte was only data to send, wait for more data to send
			if conn.sendEmpty {
				continue
			}
		}

		logger.Println("blocking until can send data")
		logger.Printf("bytes in flight: %d, receiver window: %d\n", conn.getBytesInFlight(), conn.recvrWindow)
		logger.Printf("UNA: %d, NXT: %d, LBW: %d, writeFull: %v, sendEmpty: %v\n", conn.sendUnacked, conn.sendNext, conn.sendLBW, conn.writeFull, conn.sendEmpty)

		// Block until we can send data (bytes in flight < receiver's window size)
		for conn.getBytesInFlight() == conn.recvrWindow && conn.state != CLOSED {
			conn.ackedCond.Wait()

			// If receiver window is 0 but have bytes to send, start ZWP
			if conn.recvrWindow == 0 {
				logger.Println("ZWP while blocking until in window")
				conn.handleZWP()
				// If probe byte was only data to send, wait for more data to send
				if conn.sendEmpty {
					continue
				}
			}
		}
		if conn.state == CLOSED {
			return
		}

		logger.Printf("calculating data to send\n")
		logger.Printf("bytes in flight: %d, receiver window: %d\n", conn.getBytesInFlight(), conn.recvrWindow)
		logger.Printf("UNA: %d, NXT: %d, LBW: %d, writeFull: %v, sendEmpty: %v\n", conn.sendUnacked, conn.sendNext, conn.sendLBW, conn.writeFull, conn.sendEmpty)
		maxToSend := conn.recvrWindow - conn.getBytesInFlight()
		totalToSend := conn.getNumBytesToSend()
		if totalToSend > maxToSend {
			logger.Printf("limited to sending %d bytes\n", maxToSend)
			totalToSend = maxToSend // limit amount of bytes in flight based on receiver's window
		} else {
			conn.sendEmpty = true // if not limited, send all possible data; now empty
		}
		logger.Printf("sending %d total bytes now with starting rel seq num %d\n", totalToSend, conn.currSeqNum - conn.startSeqNum)

		// Send data in chunks up to max payload size
		for startInd := uint(0); startInd < totalToSend; startInd += maxPayloadSize {
			toSend := min(maxPayloadSize, totalToSend-startInd)
			bytesToSend := make([]byte, toSend)
			for i := uint(0); i < toSend; i++ {
				bytesToSend[i] = conn.sendBuffer[conn.sendNext]
				conn.sendNext = (conn.sendNext + 1) % bufferSize
			}
			logger.Printf("sending packet with %d bytes with rel seq num %d\n", toSend, conn.currSeqNum - conn.startSeqNum)
			conn.sendMsg(bytesToSend, conn.currSeqNum, header.TCPFlagAck, true)
			conn.currSeqNum += uint32(toSend)
		}

		// If CLOSE has been initiated and sent all data in buffer, send FIN+ACK
		conn.stateMutex.Lock();
		if conn.sendFin && conn.sendNext == conn.sendLBW && 
		   (conn.state == ESTABLISHED || conn.state == CLOSE_WAIT) {
			if conn.state == ESTABLISHED {
				conn.state = FIN_WAIT1
			} else { // CLOSE-WAIT
				conn.state = LAST_ACK
			}
			conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagFin|header.TCPFlagAck, true)
			conn.currSeqNum++
			conn.stateMutex.Unlock();
			return // no more data to send (beside retransmits)
		}
		conn.stateMutex.Unlock();
	}
}

// -------------------------------------------------------------------------------------------------
// Methods for handling retransmissions and ZWP

func (conn *TCPConn) handleZWP() {
	byteToSend := make([]byte, 1)
	byteToSend[0] = conn.sendBuffer[conn.sendNext]
	
	// Increment current seq num and NXT, so handler will treat a 
	// received ACK for the byte when the window opens up as valid
	conn.currSeqNum++
	conn.sendNext = (conn.sendNext + 1) % bufferSize		
	if conn.sendNext == conn.sendLBW {
		conn.sendEmpty = true
	}
	probeInterval := conn.rto
	zwpInterval := time.NewTicker(probeInterval)
zwpLoop:
	for {
		conn.sendMutex.Unlock()
		select {
		case <-zwpInterval.C:
			conn.sendMutex.Lock()
			conn.sendMsg(byteToSend, conn.currSeqNum-1, header.TCPFlagAck, false)
			zwpInterval.Stop()
			probeInterval *= 2 // increase exponentially between probes
			zwpInterval = time.NewTicker(probeInterval)
		case <-conn.zwpChan:
			conn.sendMutex.Lock()
			if conn.recvrWindow > 0 {
				zwpInterval.Stop()
				break zwpLoop
			}
		}
	}
	logger.Println("exited ZWP")
}

// Retransmission handling, launched as goroutine for established connection
func (conn *TCPConn) handleRetransmission() {
	// Ticker for retransmission
	ticker := time.NewTicker(conn.rto)
	for {
		select {
		case updated := <-conn.rtoUpdated:
			ticker.Stop()
			if !updated { // connection closed
				close(conn.rtoUpdated)
				return
			}
			ticker = time.NewTicker(conn.rto)
		case <-ticker.C:
			conn.retransMutex.RLock()
			if len(conn.retransmissionQueue) > 0 {
				// Get first element from queue to retransmit
				toRetransmit := conn.retransmissionQueue[0]
				if toRetransmit.attempts > maxAttempts { // close connection if exceeded max attempts
					conn.retransMutex.RUnlock()
					conn.stateMutex.RLock()
					logger.Printf("too many retransmits, cleaning up conn in state %s\n", getStatusStr(conn.state))
					if conn.state == SYN_SENT { // if was an attempted Connect(), notify user
						conn.establishedChan <- fmt.Errorf("timed out")
					}
					conn.stateMutex.RUnlock()
					conn.lockCloseAndCleanUp()
					return
				}
				logger.Printf("Retransmitting segment (%d) with rel seq num %d\n", toRetransmit.attempts, toRetransmit.seqNum - conn.startSeqNum)
				// Resend segment
				conn.sendMsg(toRetransmit.segment, toRetransmit.seqNum, toRetransmit.flags, false)
				toRetransmit.attempts++
				toRetransmit.timeSent = time.Now()

				conn.rto *= 2
				ticker.Stop()
				ticker = time.NewTicker(conn.rto)
			}
			conn.retransMutex.RUnlock()
		}
	}
}

// Checks if there are any segments that can be removed from retransmission queue because they were ACKed
func (conn *TCPConn) removeRetransmissions(ackNum uint32) {
	logger.Printf("removing retransmissions for conn %d, ack %d\n", conn.ID, ackNum)
	mostRecentAcked := -1
	var notRetransmitted *retransmission = nil
	conn.retransMutex.Lock()
	if len(conn.retransmissionQueue) > 0 {
		UNA := conn.retransmissionQueue[0].seqNum
		for i, retransmit := range conn.retransmissionQueue {
			if retransmit.seqNum - UNA < ackNum - UNA && ackNum - UNA <= conn.currSeqNum - UNA { // TODO: partial ACK?
				logger.Printf("removed retranmission with rel seq num %d\n", retransmit.seqNum - conn.startSeqNum)
				mostRecentAcked = i
				if retransmit.attempts == 1 {
					notRetransmitted = retransmit
				}
			}
		}
		conn.retransmissionQueue = conn.retransmissionQueue[mostRecentAcked+1:]
	}
	conn.retransMutex.Unlock()
	
	// Update RTO (without lock being held, to not create deadlock with retransmission sender)
	if notRetransmitted != nil {
		// For a non-retranmitted segment, use to recalculate RTO and SRTT, per RFC 6298
		RTT := time.Since(notRetransmitted.timeSent).Seconds() * 1000
		var RTO float64
		if conn.srtt == 0 { // first measurement
			conn.srtt = RTT
			conn.rttvar = RTT / 2
			RTO = conn.srtt + 4 * conn.rttvar
		} else {
			conn.rttvar = (1-beta) * conn.rttvar + beta * math.Abs(conn.srtt - RTT)
			conn.srtt = (1-alpha)*conn.srtt + alpha*RTT
			RTO = conn.srtt + 4 * conn.rttvar
		}
		conn.rto = time.Duration(max(conn.tcpStack.RTOMin, min(conn.tcpStack.RTOMax, RTO)) * float64(time.Millisecond))
		conn.rtoUpdated <- true // send interval update to channel
	}
}

// -------------------------------------------------------------------------------------------------
// Methods for creating and closing a TCPConn

// Creates a TCPConn from the given arguments
func (stack *TCPStack) createTCPConn(srcPort uint16, destAddr netip.Addr, destPort uint16,
	startSendSeqNum uint32, startRecvSeqNum uint32) *TCPConn {
	sendMutex := sync.Mutex{}
	recvMutex := sync.Mutex{}
	conn := &TCPConn{
		tcpStack:            stack,
		ID:                  stack.nextSocketID,
		state:               CLOSED,
		stateMutex:          &sync.RWMutex{},
		srcPort:             srcPort,
		destAddr:            destAddr,
		destPort:            destPort,
		establishedChan:     make(chan error),
		zwpChan:             make(chan bool, 1),
		sendMutex:           &sendMutex,
		sendBuffer:          make([]byte, bufferSize),
		sendUnacked:         0,
		sendNext:            0,
		sendLBW:             0,
		writeFull:           false,
		sendEmpty:           true,
		toSendCond:          sync.NewCond(&sendMutex),
		ackedCond:           sync.NewCond(&sendMutex),
		sendFin:             false,
		recvMutex:           &recvMutex,
		recvBuffer:          make([]byte, bufferSize),
		recvLBR:             0,
		recvNext:            0,
		readEmpty:           true,
		canReadCond:         sync.NewCond(&recvMutex),
		earlyArrivals:       make([]earlyArrival, 0),
		recvFin:             false,
		startSeqNum:         startSendSeqNum,
		currSeqNum:          startSendSeqNum,
		startAckNum:         startRecvSeqNum,
		currAckNum:          startRecvSeqNum,
		retransmissionQueue: make([]*retransmission, 0),
		retransMutex:        &sync.RWMutex{},
		rto:                 time.Duration(stack.RTOMin * float64(time.Millisecond)),
		srtt: 				 0,
		rtoUpdated:  		 make(chan bool),
	}
	stack.nextSocketID++
	return conn
}

// Closes and cleans-up the connection, unblocking any reads/writes and causing
// any per-connection go-routines to exit. Locks all relevant mutexes of the
// connection before performing the operation
func (conn *TCPConn) lockCloseAndCleanUp() {
	conn.sendMutex.Lock()
	conn.recvMutex.Lock()
	conn.stateMutex.Lock()
	defer conn.sendMutex.Unlock()
	defer conn.recvMutex.Unlock()
	defer conn.stateMutex.Unlock()
	conn.closeAndCleanUp()
}

// Performs the same operations as `lockCloseAndCleanUp()`, but assumes
// that the connection's mutexes have already been locked.
func (conn *TCPConn) closeAndCleanUp() {
	conn.tcpStack.connsMutex.Lock()
	delete(conn.tcpStack.conns, connIden{
		srcIP:    conn.tcpStack.srcIP,
		srcPort:  conn.srcPort,
		destIP:   conn.destAddr,
		destPort: conn.destPort,
	})
	conn.tcpStack.connsMutex.Unlock()

	conn.state = CLOSED
	conn.sendBuffer = nil
	conn.recvBuffer = nil
	// Notify retranmission thread to exit
	conn.rtoUpdated <- false
	// Notify blocking reads/writes and data sender thread to exit
	conn.canReadCond.Broadcast()
	conn.toSendCond.Broadcast()
	conn.ackedCond.Broadcast()
}

// -------------------------------------------------------------------------------------------------
// Methods for manipulating pointers in send/receive buffers

// Finds the positive difference between two pointers (ptr2 - ptr1) in a
// receive/send ring buffer
func diffBufPtrs(ptr1 uint, ptr2 uint) uint {
	if ptr2 >= ptr1 {
		return ptr2 - ptr1
	}
	return bufferSize - (ptr1 - ptr2)
}

// Gets the number of bytes in flight for the TCPConn
func (conn *TCPConn) getBytesInFlight() uint {
	bytesInFlight := diffBufPtrs(conn.sendUnacked, conn.sendNext)
	if conn.sendUnacked == conn.sendNext && conn.sendNext == conn.sendLBW && 
		conn.sendEmpty && conn.writeFull {
		bytesInFlight = bufferSize
	}
	return bytesInFlight
}

// Gets the current receiving window size for the TCPConn
func (conn *TCPConn) getWindowSize() uint16 {
	windowSize := uint16(diffBufPtrs(conn.recvNext, conn.recvLBR))
	if conn.recvLBR == conn.recvNext && conn.readEmpty {
		windowSize = uint16(bufferSize)
	}
	return windowSize
}

// Gets the number of bytes yet to be sent for the TCPConn
func (conn *TCPConn) getNumBytesToSend() uint {
	numToSend := diffBufPtrs(conn.sendNext, conn.sendLBW)
	if conn.sendNext == conn.sendLBW && !conn.sendEmpty {
		numToSend = bufferSize
	}
	return numToSend
}

// Converts a given status enum into its string representation
func getStatusStr(status int) string {
	switch status {
	case CLOSED:
		return "CLOSED"
	case LISTEN:
		return "LISTEN"
	case SYN_SENT:
		return "SYN-SENT"
	case SYN_RECEIVED:
		return "SYN-RECEIVED"
	case ESTABLISHED:
		return "ESTABLISHED"
	case FIN_WAIT1:
		return "FIN-WAIT-1"
	case FIN_WAIT2:
		return "FIN-WAIT-2"
	case CLOSE_WAIT:
		return "CLOSE-WAIT"
	case CLOSING:
		return "CLOSING"
	case LAST_ACK:
		return "LAST-ACK"
	case TIME_WAIT:
		return "TIME-WAIT"
	default:
		return "UNKNOWN"
	}
}
