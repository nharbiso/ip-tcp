EXECS = vhost vrouter

IPDEPS = pkg/ipstack/protocol.go pkg/lnxconfig/lnxconfig.go
TCPDEPS = pkg/tcpstack/protocol.go pkg/tcpstack/utils.go

.PHONY: all clean

all: $(EXECS)

vhost: cmd/vhost/main.go $(IPDEPS) $(TCPDEPS)
	go build ./cmd/$@

vrouter: cmd/vrouter/main.go $(IPDEPS)
	go build ./cmd/$@
	

clean:
	rm -rf $(EXECS)