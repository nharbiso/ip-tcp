package tcpstack

import (
	"fmt"
	"ip/pkg/ipstack"
	"net/netip"
	"os"
	"slices"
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
)

// Other related constants
const (
	TCPProtocolNumber = 6

	minPortNum uint16 = 20000
	maxPortNum uint16 = ^uint16(0)
	maxSeqNum  uint32 = ^uint32(0)

	bufferSize     uint = uint(^uint16(0))
	maxPayloadSize      = 1380 - TcpHeaderLen
)

// Retransmission constants
const (
	alpha       = 0.9
	beta        = 2.0
	RTOMin      = 100  // milliseconds
	RTOMax      = 5000 // milliseconds
	maxAttempts = 3
)

type TCPStack struct {
	ipStack      *ipstack.IPStack        // the underlying IP stack
	srcIP        netip.Addr              // the host's IP
	listeners    map[uint16]*TCPListener // map of ports to TCPListeners
	conns        map[connIden]*TCPConn   // map containing all TCPConns
	nextSocketID uint                    // ID of the next created socket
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
	tcpStack *TCPStack  // the underlying TCP stack
	ID       uint       // the ID of the socket
	state    int        // the current state of the connection (e.g. SYN_RECEIVED)
	srcPort  uint16     // the source (host) port of the connection
	destAddr netip.Addr // the destination IP of the connection
	destPort uint16     // the destination port of the connection

	// Channels for notifying blocking methods
	establishedChan chan error // channel for notifying Connect() that connection was established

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

	// Receiving buffer and metadata
	recvMutex     *sync.Mutex // for modifying fields related to sending in a thread-safe manner
	recvBuffer    []byte      // buffer of data received/to be read
	recvLBR       uint        // last byte read by host (index to start reading data from)
	recvNext      uint        // next byte to receive (preceded by all *consecutively* received segments)
	readEmpty     bool        // flag to determine if buffer is empty or not when LBR == NXT
	canReadCond   *sync.Cond  // for notifying when there is data to read from the buffer
	earlyArrivals []segment   // early arrivals, segments past LBR

	currSeqNum uint32 // the sequence number of the next byte to be sent (NXT in send buffer)
	currAckNum uint32 // the sequence number of the next byte to be received (NXT in receive buffer)

	// Retransmission metadata
	retransmissionQueue []retransmission // queue of msgs to be retransmitted
	rto                 float64          // retransmission timeout
	srtt                float64          // smoothed round trip time
}

type retransmission struct {
	segment  []byte
	attempts uint
	timeSent time.Time
	seqNum   uint32 // sequence number of this segment to be retransmitted
	flags    uint8  // flags of this segment to be retransmitted
}

type segment struct {
	start uint16 // index in buffer of start (inclusive)
	end   uint16 //	index in buffer of end (exclusive)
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
		ipStack:      ipStack,
		srcIP:        sourceIP,
		listeners:    make(map[uint16]*TCPListener),
		conns:        make(map[connIden]*TCPConn),
		nextSocketID: 0,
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
	ids := make([]uint, 0, len(stack.conns)+len(stack.listeners))
	sockets := make(map[uint]socketData)
	for _, conn := range stack.conns {
		ids = append(ids, conn.ID)
		sockets[conn.ID] = socketData{
			srcAddr:   conn.tcpStack.srcIP.String(),
			srcPort:   conn.srcPort,
			destAddr:  conn.destAddr.String(),
			destPort:  conn.destPort,
			statusStr: getStatusStr(conn.state),
		}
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
	stack.listeners[port] = listener
	return listener, nil
}

func (listener *TCPListener) Accept() (*TCPConn, error) {
	pair := <-listener.establishedChan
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

	startSendSeqNum := uint32(rand.Intn(int(maxSeqNum)))
	newConn := stack.createTCPConn(newConnIden.srcPort, addr, port, startSendSeqNum, 0)
	stack.conns[newConnIden] = newConn

	// Send SYN message - don't retransmit since its a connection establishment
	err := newConn.sendMsg(make([]byte, 0), header.TCPFlagSyn, startSendSeqNum, false)
	if err != nil {
		return nil, err
	}
	newConn.state = SYN_SENT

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
	if len(buf) == 0 {
		return 0, nil
	}

	conn.recvMutex.Lock()
	defer conn.recvMutex.Unlock()
	for conn.readEmpty {
		conn.canReadCond.Wait() // block until there is data to be read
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
	if len(data) == 0 {
		return 0, nil
	}

	conn.sendMutex.Lock()
	defer conn.sendMutex.Unlock()
	for i := 0; i < len(data); i++ {
		for conn.writeFull {
			conn.ackedCond.Wait() // block until data can be written
		}
		conn.sendBuffer[conn.sendLBW] = data[i]
		conn.sendLBW = (conn.sendLBW + 1) % bufferSize
		if conn.sendLBW == conn.sendUnacked { // filled space in buffer reserved for sending
			conn.writeFull = true
		}
	}
	if conn.sendEmpty {
		// if data to send was previously empty, signal go routine that more data can be sent now
		conn.sendEmpty = false
		conn.toSendCond.Signal()
	}
	return len(data), nil
}

func (stack *TCPConn) Close() error {
	return nil
}

// -----------------------------------------------------------------------------
// Private helper functions for sending/receiving TCP packets

// Creates a handler for receiving TCP protocol packets; handles packets according
// to the TCP state machine
func getTCPHandler(tcpStack *TCPStack) ipstack.HandlerFunc {
	return func(ipStack *ipstack.IPStack, src netip.Addr, dst netip.Addr, ttl int, ipMsg []byte) {
		tcpHeader := parseTCPHeader(ipMsg)

		msgConnIden := connIden{
			srcIP:    dst,
			srcPort:  tcpHeader.DstPort,
			destIP:   src,
			destPort: tcpHeader.SrcPort,
		}
		if conn, exists := tcpStack.conns[msgConnIden]; exists {
			conn.sendMutex.Lock()
			newWinSize := uint(tcpHeader.WindowSize)
			if newWinSize != conn.recvrWindow {
				conn.ackedCond.Broadcast()
			}
			conn.recvrWindow = newWinSize
			conn.sendMutex.Unlock()

			// Based on state of connection, determine how to handle packet
			switch conn.state {
			case CLOSED:
				// drop packet
			case SYN_RECEIVED:
				// establish connection upon receiving ACK, otherwise drop packet
				if tcpHeader.Flags == header.TCPFlagAck {
					conn.currSeqNum = tcpHeader.AckNum
					conn.state = ESTABLISHED
					go conn.sendData()
					if listener, exists := tcpStack.listeners[tcpHeader.DstPort]; exists {
						listener.establishedChan <- struct {
							*TCPConn
							error
						}{conn, nil}
					}
				}
			case SYN_SENT:
				// establish connection upon receiving SYN+ACK, otherwise drop packet
				if tcpHeader.Flags == header.TCPFlagSyn|header.TCPFlagAck {
					conn.currSeqNum = tcpHeader.AckNum
					conn.currAckNum = tcpHeader.SeqNum + 1
					conn.state = ESTABLISHED
					go conn.sendData()

					// send ACK message back
					// TODO: what to do for retransmission here
					err := conn.sendMsg(make([]byte, 0), header.TCPFlagAck, conn.currSeqNum, false)
					if err != nil {
						conn.establishedChan <- err
					} else {
						conn.establishedChan <- nil
					}
				}
			case ESTABLISHED:
				// Handle ACK for sent data
				if tcpHeader.Flags == header.TCPFlagAck {
					conn.sendMutex.Lock()
					// Compare received ack number with current seq number
					bytesInFlight := (conn.sendNext - conn.sendUnacked) % bufferSize
					bytesAcked := bytesInFlight - uint(conn.currSeqNum-tcpHeader.AckNum)
					if 0 < bytesAcked && bytesAcked <= bytesInFlight {
						conn.sendUnacked = (conn.sendUnacked + bytesAcked) % bufferSize
						conn.writeFull = false
						conn.ackedCond.Broadcast()
					}
					// Check if there are any segments that can be removed from retransmission queue because they were ACKed
					for i, retransmit := range conn.retransmissionQueue {
						if retransmit.seqNum+uint32(len(retransmit.segment)) <= tcpHeader.AckNum {
							conn.retransmissionQueue = append(conn.retransmissionQueue[:i], conn.retransmissionQueue[i+1:]...)
							// reset RTO and SRTT
							conn.srtt = (1-alpha)*conn.srtt + alpha*float64(time.Since(retransmit.timeSent).Milliseconds())
							conn.rto = max(RTOMin, min(RTOMax, beta*conn.srtt))
							break
						}
					}
					conn.sendMutex.Unlock()
				}

				// Handle received data
				tcpPayload := ipMsg[TcpHeaderLen:]
				if len(tcpPayload) > 0 {
					conn.recvMutex.Lock()
					offset := tcpHeader.SeqNum - conn.currAckNum // where to start reading data in buffer
					if offset < uint32(conn.getWindowSize()) {   // buffer has room for received data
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
							bytesCanRead := (currInd - startInd) % bufferSize

							// Coalesce bytes able to be read with any early arrivals

							conn.currAckNum += uint32(bytesCanRead)
							conn.recvNext = (conn.recvNext + bytesCanRead) % bufferSize

							if conn.readEmpty {
								conn.readEmpty = false
								conn.canReadCond.Signal()
							}
						} else { // not contiguous, add to early arrivals

						}
					}
					// TODO: what to do with this for retransmissions
					conn.sendMsg(make([]byte, 0), header.TCPFlagAck, conn.currSeqNum, false) // send back ACK w/ empty message
					conn.recvMutex.Unlock()
				}
			}
		} else if listener, exists := tcpStack.listeners[tcpHeader.DstPort]; exists {
			if tcpHeader.Flags == header.TCPFlagSyn {
				// listener received SYN, try to establish new connection
				startSeqNum := uint32(rand.Intn(int(maxSeqNum)))
				newConn := tcpStack.createTCPConn(
					listener.listenPort, src, tcpHeader.SrcPort,
					startSeqNum, tcpHeader.SeqNum,
				)
				newConn.currAckNum++
				newConn.state = SYN_RECEIVED
				listener.tcpStack.conns[connIden{
					srcIP:    tcpStack.srcIP,
					srcPort:  newConn.srcPort,
					destIP:   newConn.destAddr,
					destPort: newConn.destPort,
				}] = newConn

				// Send back SYN+ACK message - don't retransmit since its a connection establishment
				err := newConn.sendMsg(make([]byte, 0), header.TCPFlagSyn|header.TCPFlagAck, newConn.currSeqNum, false)
				if err != nil {
					// TODO: retry?
					listener.establishedChan <- struct {
						*TCPConn
						error
					}{nil, err}
				}
			} // if listener did not receive SYN, drop packet
		} else {
			fmt.Fprintf(os.Stderr, "Error: received packet for no known socket, dropping...\n")
		}
	}
}

// Gets the current receiving window size for the TCPConn
func (conn *TCPConn) getWindowSize() uint16 {
	windowSize := uint16((conn.recvLBR - conn.recvNext) % bufferSize)
	if (conn.recvLBR == conn.recvNext) && conn.readEmpty {
		windowSize = uint16(bufferSize)
	}
	return windowSize
}

// Sends a TCP packet with the given message and flags to the given destination IP address
// Determines and sets the header's checksum before sending
func (conn *TCPConn) sendMsg(msg []byte, flags uint8, seqNum uint32, addToRetransmit bool) error {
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
	// if not a retransmission, append to retransmission queue
	if addToRetransmit {
		conn.retransmissionQueue = append(conn.retransmissionQueue, retransmission{
			segment:  append(headerBytes, msg...),
			attempts: 0,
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
		// Block until there is data to send
		for conn.sendEmpty {
			conn.toSendCond.Wait()
		}
		// Block until we can send data (bytes in flight < receiver's window size)
		for (conn.sendNext-conn.sendUnacked)%bufferSize >= conn.recvrWindow {
			conn.ackedCond.Wait()
		}

		maxToSend := conn.recvrWindow - (conn.sendNext-conn.sendUnacked)%bufferSize
		totalToSend := (conn.sendLBW - conn.sendNext) % bufferSize
		if totalToSend > maxToSend {
			totalToSend = maxToSend // limit amount of bytes in flight based on receiver's window
		} else {
			conn.sendEmpty = true // if not limited, send all possible data; now empty
		}

		// Send data in chunks up to max payload size
		for startInd := uint(0); startInd < totalToSend; startInd += maxPayloadSize {
			toSend := min(maxPayloadSize, totalToSend-startInd)
			bytesToSend := make([]byte, toSend)
			for i := uint(0); i < totalToSend; i++ {
				bytesToSend[i] = conn.sendBuffer[conn.sendNext]
				conn.sendNext = (conn.sendNext + 1) % bufferSize
			}
			conn.sendMsg(bytesToSend, header.TCPFlagAck, conn.currSeqNum, true)
			conn.currAckNum += uint32(toSend)
		}
	}
}

// Retransmission handling
func (conn *TCPConn) handleRetransmission() {
	// Ticker for retransmission
	ticker := time.NewTicker(time.Duration(conn.rto * float64(time.Millisecond)))
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if len(conn.retransmissionQueue) > 0 {
				// get first element from queue to retransmit
				toRetransmit := conn.retransmissionQueue[0]
				fmt.Println("Retransmitting segment with seq num:", toRetransmit.seqNum)
				if toRetransmit.attempts > maxAttempts {
					// close connection
					conn.Close()
					return
				}
				// resend segment
				conn.sendMsg(toRetransmit.segment, header.TCPFlagAck, toRetransmit.seqNum, false)
				// update fields since retransmission happened
				toRetransmit.attempts++
				toRetransmit.timeSent = time.Now()
			}
		}
	}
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
		srcPort:             srcPort,
		destAddr:            destAddr,
		destPort:            destPort,
		establishedChan:     make(chan error),
		sendMutex:           &sendMutex,
		sendBuffer:          make([]byte, bufferSize),
		sendUnacked:         0,
		sendNext:            0,
		sendLBW:             0,
		writeFull:           false,
		sendEmpty:           true,
		toSendCond:          sync.NewCond(&sendMutex),
		ackedCond:           sync.NewCond(&sendMutex),
		recvMutex:           &recvMutex,
		recvBuffer:          make([]byte, bufferSize),
		recvLBR:             0,
		recvNext:            0,
		readEmpty:           true,
		canReadCond:         sync.NewCond(&recvMutex),
		earlyArrivals:       make([]segment, 0),
		currSeqNum:          startSendSeqNum,
		currAckNum:          startRecvSeqNum,
		retransmissionQueue: make([]retransmission, 0),
		rto:                 RTOMin,
	}
	stack.nextSocketID++
	return conn
}

// Converts a given status enum into its string representation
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
