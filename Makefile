MODULE := pam_ussh
NEED_SYMLINK := $(shell if ! stat -q .go/src 2>&1 > /dev/null ; then echo "yes" ; fi)

module:
	GOPATH=${PWD}/.go go build -buildmode=c-shared -buildvcs=false -o pam_ussh.so

# test: *.go .go/src
# 	GOPATH=${PWD}/.go go test -cover

.go/src:
	-mkdir -p ${PWD}/.go/src
ifeq ($(NEED_SYMLINK),yes)
	ln -s ${PWD} ${PWD}/.go/src/pam-ussh
endif
	GOPATH=${PWD}/.go go mod download
	GOPATH=${PWD}/.go go mod verify

clean:
	go clean
	-rm -f ${MODULE}.so ${MODULE}.h
	-rm -rf .go/

.PHONY: test module download_deps clean
