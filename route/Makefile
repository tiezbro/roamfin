CC ?= cc
CFLAGS ?= -Os -Wall -Wextra -Werror -std=c11
.PHONY: all clean test
all: msroute
msroute: msroute.c
	$(CC) $(CFLAGS) -o $@ $<
test_route: test_route.c msroute.c
	$(CC) $(CFLAGS) -o $@ test_route.c
test_transport: test_transport.c msroute.c
	$(CC) $(CFLAGS) -o $@ $<
test: test_route test_transport msroute
	./test_transport
	./test_route
	./msroute check fixture.txt 192.168.50.2 $(MSROUTE_CHECK_FLAGS)
	@if test -s ../data/cn4.txt; then \
	  ./msroute check ../data/cn4.txt 192.168.50.2 $(MSROUTE_CHECK_FLAGS) | grep -F "validated=$$(awk 'NF && $$1 !~ /^#/ {n++} END {print n+0}' ../data/cn4.txt) "; \
	fi
clean:
	@for file in msroute test_route test_transport; do test ! -f "$$file" || unlink "$$file"; done
