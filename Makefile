EXECS = vhost vrouter

DEPS = pkg/ipstack/protocol.go pkg/tcpstack/protocol.go pkg/tcpstack/utils.go pkg/lnxconfig/lnxconfig.go

.PHONY: all clean

all: $(EXECS)

$(EXECS): %: cmd/%/main.go $(DEPS)
	go build ./cmd/$@

clean:
	rm -rf $(EXECS)