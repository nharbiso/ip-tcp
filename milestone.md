Within our virtual IP/link layer stack, we will store the following:
 - a map from interface identifier to a structure containing the opened UDP socket for said interface and channel for disabling/enabling that interface
 - a routing table: a map from metadata describing a local network (e.g. 128.0.3.23/24) to either an interface identifier (with a special one referring to the current host, indicating that a given packet should be sent up) and another IP address
 - a global map from protocol numbers to the active handler for that protocol type

We will provide three functions via an API for IP functionality.
 - setupIP(configInfo) - this will initially fill in the above variables as according to the starting network configuration
   - it will also start a goroutine for each interface the host has, which will listen on
      - that interface's UDP port for any packets
         - once a packet is received, it verify its correctness (drop if its TTL is 0, or checksum doesn't match)
            - it will then perform the logic of send() on the received packet (for either forwarding or sending the packet up)
         - if the interface is disabled, then it will drop any received packet; until it is later enabled
      - a channel, which upon receiving a certain message will either enable or disable the given socket
 - send(dest, protocol, data) - this will construct an IP packet with the given data, destination, and protocol type
    - based on the destination address, it will consult the routing table for the longest prefix match, and recursively find the interface by which send the packet to the next hop
    - then, will send the packet on that interface's UDP port to the next hop
      - if the interface identifier is the special one that corresponds to the current host, then based on the packet's protocol number, it will consult the global map of handlers and call the appropriate handler with parsed packet
 - startHandler(protocol, handlerFunc) - this will update the global handler map with the given handler function
    - will provide 2 global handler variables
      - one following the specification for the test packets (protocol 0), that will print out the received packet's contents
      - one following the specificaiton for the RIP packets (protocol 2000), which will update the routing table based on the received packet's contents
 - disable(interfaceIden) - will send a disable interface message to the interface's goroutine via its channel
 - enable(interfaceIden) - will send an enable interface message to the interface's goroutine via its channel