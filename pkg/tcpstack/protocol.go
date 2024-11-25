package tcpstack

import (
	"fmt"
	"io"
	"ip/pkg/ipstack"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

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

	// Retransmission constants
	alpha       = 0.9
	beta        = 2.0
	RTOMin      = 100  // milliseconds
	RTOMax      = 5000 // milliseconds
	maxAttempts = 3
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
	} // channel for notifying Accept()
	// that connection was established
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
	sentFin     bool        // whether to send a FIN (close initiated)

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
	retransmissionQueue []*retransmission // queue of msgs to be retransmitted
	rto                 float64           // retransmission timeout
	srtt                float64           // smoothed round trip time
	rtoIntervalChannel  chan float64      // channel to signal RTO interval
}

// Struct representing a segment that has yet to be ACKed
type retransmission struct {
	segment  []byte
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
		ipStack:        ipStack,
		srcIP:          sourceIP,
		listeners:      make(map[uint16]*TCPListener),
		listenersMutex: &sync.RWMutex{},
		conns:          make(map[connIden]*TCPConn),
		connsMutex:     &sync.RWMutex{},
		nextSocketID:   0,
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
	stack.listenersMutex.Lock()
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
	// TODO: retransmit, if fails send "timed out" err to establishedChan
	newConn.stateMutex.Lock()
	err := newConn.sendMsg(make([]byte, 0), startSendSeqNum, header.TCPFlagSyn, false)
	if err != nil {
		return nil, err
	}
	newConn.currSeqNum++ // NXT is set to ISS + 1
	newConn.state = SYN_SENT
	newConn.stateMutex.Unlock()

	// Wait until connection has been established (received SYN+ACK, sent back ACK)
	err = <-newConn.establishedChan
	if err != nil {
		return nil, err
	}

	// Start retransmission handling
	go newConn.handleRetransmission()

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
	for conn.readEmpty && !conn.recvFin && conn.state != CLOSED {
		conn.canReadCond.Wait() // block until there is data to be read or received FIN
	}
	if conn.state == CLOSED || conn.readEmpty { // if empty, we received a FIN - no more data to read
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
		// If unblocked and closed in meanwhile, return bytes written + EOF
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
			conn.toSendCond.Signal()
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
	conn.stateMutex.Lock()
	if conn.state == CLOSED {
		conn.stateMutex.Unlock()
		return fmt.Errorf("connection does not exist")
	} else if conn.state == SYN_SENT || conn.state == SYN_RECEIVED {
		// impossible state; host can only access a TCPConn once it is
		// established and then returned by Accept()/Connect()
		conn.stateMutex.Unlock()
		conn.lockCloseAndCleanUp()
		return nil
	} else if conn.state == ESTABLISHED {
		conn.state = FIN_WAIT1
	} else if conn.state == FIN_WAIT1 || conn.state == FIN_WAIT2 ||
		conn.state == CLOSING || conn.state == LAST_ACK ||
		conn.state == TIME_WAIT {
		conn.stateMutex.Unlock()
		return fmt.Errorf("connection closing")
	} else if conn.state == CLOSE_WAIT {
		conn.state = LAST_ACK
	}
	conn.stateMutex.Unlock()

	// Notify that FIN segment to be sent
	conn.toSendCond.Signal()
	return nil
}

func (stack *TCPStack) SendFile(filepath string, dstIP netip.Addr, port uint16) {
	// check for file existance
	_, err := os.ReadFile(filepath)
	if err != nil {
		fmt.Printf("Error reading file: %v\n", err)
		return
	}

	// establish connection
	conn, err := stack.Connect(dstIP, port)
	if err != nil {
		fmt.Printf("Error establishing connection: %v\n", err)
		return
	}

	// send file
	file, err := os.Open(filepath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		err = conn.Close()
		if err != nil {
			fmt.Printf("Error closing connection: %v\n", err)
		}
		return
	}
	defer file.Close()
	bytesSent := 0
	for { // loop write file until done or error
		buf := make([]byte, maxPayloadSize)
		n, err := file.Read(buf)
		if err == io.EOF {
			// successful read and transmission, close conn
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			break
		}
		if err != nil {
			// some other error, still close conn
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			fmt.Printf("Error reading file: %v\n", err)
			return
		}
		n, err = conn.Write(buf[:n])
		if err != nil {
			// error writing, still close conn
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			fmt.Printf("Error writing to connection: %v\n", err)
			return
		}
		bytesSent += n
		fmt.Printf("Sent %d bytes so far\n", bytesSent)
	}
	fmt.Printf("Sent %d bytes\n", bytesSent)
}

func (stack *TCPStack) RecvFile(filepath string, port uint16) {
	// establish listener
	listener, err := stack.Listen(port)
	if err != nil {
		fmt.Printf("Error listening on port %d: %v\n", port, err)
		return
	}
	// accept connection
	conn, err := listener.Accept()
	if err != nil {
		fmt.Printf("Error accepting connection: %v\n", err)
		err = listener.Close()
		if err != nil {
			fmt.Printf("Error closing listener: %v\n", err)
		}
		return
	}
	// open file
	file, err := os.Create(filepath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		err = listener.Close()
		if err != nil {
			fmt.Printf("Error closing listener: %v\n", err)
		}
		err = conn.Close()
		if err != nil {
			fmt.Printf("Error closing connection: %v\n", err)
		}
		return
	}
	defer file.Close()
	bytesReceived := 0
	for { // loop read file until done or error
		buf := make([]byte, maxPayloadSize)
		n, err := conn.Read(buf)
		file.Write(buf[:n])
		bytesReceived += n
		if err == io.EOF {
			// successful read and transmission, close conn and listener
			err = listener.Close()
			if err != nil {
				fmt.Printf("Error closing listener: %v\n", err)
			}
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			break
		}
		if err != nil {
			// some other error, still close conn and listener
			err = listener.Close()
			if err != nil {
				fmt.Printf("Error closing listener: %v\n", err)
			}
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			fmt.Printf("Error reading from connection: %v\n", err)
			return
		}
	}
	fmt.Printf("Received %d bytes\n", bytesReceived)
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// Creates a handler for receiving TCP protocol packets; handles packets according
// to the TCP state machine
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func(ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := parseTCPHeader(ipMsg)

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
			conn.stateMutex.Lock()
			conn.sendMutex.Lock()
			conn.recvMutex.Lock()
			defer conn.stateMutex.Unlock()
			defer conn.sendMutex.Unlock()
			defer conn.recvMutex.Unlock()

			// Update window size appropriately
			newWinSize := uint(tcpHeader.WindowSize)
			if newWinSize != conn.recvrWindow {
				conn.ackedCond.Broadcast()
				if conn.state == ESTABLISHED {
					conn.zwpChan <- true
				}
			}
			if newWinSize != conn.recvrWindow {
				conn.ackedCond.Broadcast()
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
				if tcpHeader.Flags&header.TCPFlagAck != 0 {
					if tcpHeader.AckNum != conn.currSeqNum {
						// ACK number was invalid, send back RST
						if tcpHeader.Flags&header.TCPFlagRst == 0 {
							conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagRst, false)
						}
						return
					}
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
					// TODO: any segments on the retransmission queue that are thereby acknowledged should be removed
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
					(tcpHeader.SeqNum-conn.currAckNum < recvWinSize))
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
						// start retransmission for listener
						go conn.handleRetransmission()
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
					// if ACK is for something not sent, send back ACK and return
					if tcpHeader.AckNum-conn.startSeqNum > conn.currSeqNum-conn.startSeqNum {
						conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false)
						return
					}

					bytesInFlight := diffBufPtrs(conn.sendUnacked, conn.sendNext)
					bytesAcked := bytesInFlight - uint(conn.currSeqNum-tcpHeader.AckNum)
					// Compare received ACK number with current SEQ number
					if 0 < bytesAcked && bytesAcked <= bytesInFlight { // bytes were ACKed!
						conn.sendUnacked = (conn.sendUnacked + bytesAcked) % bufferSize
						conn.writeFull = false
						conn.ackedCond.Broadcast()

						// Check if there are any segments that can be removed from retransmission queue because they were ACKed
						for i, retransmit := range conn.retransmissionQueue {
							if retransmit.seqNum <= tcpHeader.AckNum {
								conn.retransmissionQueue = append(conn.retransmissionQueue[:i], conn.retransmissionQueue[i+1:]...)
								// reset RTO and SRTT
								conn.srtt = (1-alpha)*conn.srtt + alpha*float64(time.Since(retransmit.timeSent).Milliseconds())
								conn.rto = max(RTOMin, min(RTOMax, beta*conn.srtt))
								conn.rtoIntervalChannel <- conn.rto // send interval update to channel
								break
							}
						}
					}
				}

				// If ACK was for FIN, enter appropriate succeeding state
				if conn.sentFin && tcpHeader.AckNum == conn.currSeqNum {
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
				offset := tcpHeader.SeqNum - conn.currAckNum

				// Read data into the buffer
				startInd := (conn.recvNext + uint(offset)) % bufferSize
				currInd := startInd
				for i := uint(0); i < uint(len(tcpPayload)); i++ {
					conn.recvBuffer[currInd] = tcpPayload[i]
					currInd = (currInd + 1) % bufferSize
					if currInd == conn.recvLBR {
						break
					}
				}

				if offset == 0 { // received data is contiguous with previously received data
					// Coalesce bytes able to be read with any early arrivals
					for _, earlyArrival := range conn.earlyArrivals {
						if currInd != earlyArrival.start {
							break
						}
						currInd = earlyArrival.end
					}

					// Increment ACK number based on number of consecutive bytes now able to be read
					bytesCanRead := diffBufPtrs(startInd, currInd)
					conn.currAckNum += uint32(bytesCanRead)
					conn.recvNext = (conn.recvNext + bytesCanRead) % bufferSize

					if conn.readEmpty { // if formerly no bytes to be read, now there are some
						conn.readEmpty = false
						conn.canReadCond.Broadcast()
					}
				} else { // not contiguous, add to early arrivals sorted in increasing order
					idx := sort.Search(len(conn.earlyArrivals), func(i int) bool {
						return currInd <= conn.earlyArrivals[i].start
					})
					conn.earlyArrivals = append(
						append(conn.earlyArrivals[:idx], earlyArrival{startInd, currInd}),
						conn.earlyArrivals[idx:]...,
					)
				}
				if conn.recvFin && conn.currAckNum == conn.recvFinSeqNum {
					conn.currAckNum++ // acknowledge FIN if received all other data
				}
				conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false) // send back ACK
			}

			// Check for FIN flag set
			if tcpHeader.Flags&header.TCPFlagFin != 0 {
				conn.recvFin = true
				conn.recvFinSeqNum = tcpHeader.SeqNum
				if conn.state == SYN_RECEIVED || conn.state == ESTABLISHED {
					conn.state = CLOSE_WAIT
				}
				if conn.state == FIN_WAIT1 {
					if tcpHeader.AckNum == conn.currSeqNum+1 {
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

				if conn.currAckNum == conn.recvFinSeqNum {
					// other data already received, can acknowledge FIN
					conn.currAckNum++
					conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagAck, false) // send back ACK
				}
				conn.canReadCond.Broadcast() // signal to any blocking reads that no more data can be read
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
				// TODO: add to retransmit queue, if not ACKed clean-up and close
				err := newConn.sendMsg(make([]byte, 0), newConn.currSeqNum, header.TCPFlagSyn|header.TCPFlagAck, false)
				if err != nil {
					listener.establishedChan <- struct {
						*TCPConn
						error
					}{nil, err}
				}
				newConn.currSeqNum++ // NXT is set to ISS + 1
			} // otherwise, drop packet
		} else {
			fmt.Fprintf(os.Stderr, "Error: received packet for no known socket, dropping...\n")
		}
	}
}

// Gets the current receiving window size for the TCPConn
func (conn *TCPConn) getWindowSize() uint16 {
	windowSize := uint16(diffBufPtrs(conn.recvNext, conn.recvLBR))
	if (conn.recvLBR == conn.recvNext) && conn.readEmpty {
		windowSize = uint16(bufferSize)
	}
	return windowSize
}

// Sends a TCP packet with the given message and flags to the given destination IP address
// Determines and sets the header's checksum before sending
func (conn *TCPConn) sendMsg(msg []byte, seqNum uint32, flags uint8, addToRetransmit bool) error {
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
	// Append to retransmission queue if needed
	if addToRetransmit {
		conn.retransmissionQueue = append(conn.retransmissionQueue, &retransmission{
			segment:  append(headerBytes, msg...),
			attempts: 1,
			timeSent: time.Now(),
			seqNum:   seqNum,
			flags:    flags,
		})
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
		for conn.sendEmpty && conn.state != FIN_WAIT1 &&
			conn.state != LAST_ACK && conn.state != CLOSED {
			conn.toSendCond.Wait()
		}
		if conn.state == CLOSED {
			return
		}
		// Block until we can send data (bytes in flight < receiver's window size)
		for diffBufPtrs(conn.sendUnacked, conn.sendNext) >= conn.recvrWindow && conn.state != CLOSED {
			conn.ackedCond.Wait()
		}
		if conn.state == CLOSED {
			return
		}

		if conn.recvrWindow == 0 {
			// zero window probing
			// make packet
			fmt.Println("Zero window probing")
			byteToSend := make([]byte, 1)
			byteToSend[0] = conn.sendBuffer[conn.sendNext]
			tcpHeader := &header.TCPFields{
				SrcPort:    conn.srcPort,
				DstPort:    conn.destPort,
				SeqNum:     conn.currSeqNum,
				AckNum:     conn.currAckNum,
				DataOffset: TcpHeaderLen,
				Flags:      header.TCPFlagAck,
				WindowSize: conn.getWindowSize(),
			}
			tcpHeader.Checksum = computeTCPChecksum(tcpHeader, conn.tcpStack.srcIP, conn.destAddr, byteToSend)
			headerBytes := header.TCP(make([]byte, TcpHeaderLen))
			headerBytes.Encode(tcpHeader)

			zwpInterval := time.NewTicker(500 * time.Millisecond)
			defer zwpInterval.Stop()
		zwp:
			for {
				select {
				case <-zwpInterval.C:
					conn.tcpStack.ipStack.Send(conn.destAddr, TCPProtocolNumber, append(headerBytes, byteToSend...))
				case <-conn.zwpChan:
					if conn.recvrWindow > 0 {
						break zwp
					}
				}
			}
			// broken out only once ZWP has ended, so packet has been received and we can increment next
			conn.sendNext = (conn.sendNext + 1) % bufferSize
		} else {
			maxToSend := conn.recvrWindow - diffBufPtrs(conn.sendUnacked, conn.sendNext)
			totalToSend := diffBufPtrs(conn.sendNext, conn.sendLBW)
			if totalToSend > maxToSend {
				totalToSend = maxToSend // limit amount of bytes in flight based on receiver's window
			} else {
				conn.sendEmpty = true // if not limited, send all possible data; now empty
			}

			// Send data in chunks up to max payload size
			for startInd := uint(0); startInd < totalToSend; startInd += maxPayloadSize {
				toSend := min(maxPayloadSize, totalToSend-startInd)
				bytesToSend := make([]byte, toSend)
				for i := uint(0); i < toSend; i++ {
					bytesToSend[i] = conn.sendBuffer[conn.sendNext]
					conn.sendNext = (conn.sendNext + 1) % bufferSize
				}
				conn.sendMsg(bytesToSend, conn.currSeqNum, header.TCPFlagAck, true)
				conn.currSeqNum += uint32(toSend)
			}
		}

		// If CLOSE has been initiated and sent all data in buffer, send FIN+ACK
		if (conn.state == FIN_WAIT1 || conn.state == LAST_ACK) &&
			!conn.sentFin && conn.sendNext == conn.sendLBW {
			conn.sentFin = true
			// TODO: retransmit FIN
			conn.sendMsg(make([]byte, 0), conn.currSeqNum, header.TCPFlagFin|header.TCPFlagAck, false)
			conn.currSeqNum++
			return // no more data to send (beside retransmits)
		}
	}
}

// Retransmission handling, launched as goroutine for established connection
func (conn *TCPConn) handleRetransmission() {
	// Ticker for retransmission
	ticker := time.NewTicker(time.Duration(conn.rto * float64(time.Millisecond)))
	defer ticker.Stop()
	for {
		select {
		case intervalUpdate := <-conn.rtoIntervalChannel:
			ticker.Stop()
			ticker = time.NewTicker(time.Duration(intervalUpdate * float64(time.Millisecond)))
		case <-ticker.C:
			if len(conn.retransmissionQueue) > 0 {
				// get first element from queue to retransmit
				toRetransmit := conn.retransmissionQueue[0]
				fmt.Println("Retransmitting segment with seq num:", toRetransmit.seqNum)
				if toRetransmit.attempts > maxAttempts {
					// close connection
					conn.lockCloseAndCleanUp()
					return
				}
				// resend segment
				conn.sendMsg(toRetransmit.segment, toRetransmit.seqNum, header.TCPFlagAck, false)
				// update fields since retransmission happened
				toRetransmit.attempts++
				toRetransmit.timeSent = time.Now()
			}
		}
	}
}

// Closes and cleans-up the connection, unblocking any reads/writes and causing
// any per-connection go-routines to exit. Locks all relevant mutexes of the
// connection before performing the operation
func (conn *TCPConn) lockCloseAndCleanUp() {
	conn.stateMutex.Lock()
	conn.sendMutex.Lock()
	conn.recvMutex.Lock()
	defer conn.stateMutex.Unlock()
	defer conn.sendMutex.Unlock()
	defer conn.recvMutex.Unlock()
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
	conn.canReadCond.Broadcast()
	conn.toSendCond.Broadcast()
	conn.ackedCond.Broadcast()
}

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
		sentFin:             false,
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
		rto:                 RTOMin,
		rtoIntervalChannel:  make(chan float64),
	}
	stack.nextSocketID++
	return conn
}

// Finds the positive difference between two pointers (ptr2 - ptr1) in a
// receive/send ring buffer
func diffBufPtrs(ptr1 uint, ptr2 uint) uint {
	if ptr2 >= ptr1 {
		return ptr2 - ptr1
	}
	return bufferSize - (ptr1 - ptr2)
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
