# The tests of the hsm module with SoftHSM: make -C parity hsm
FROM golang:1.27
RUN apt-get update && apt-get install -y --no-install-recommends softhsm2
ENV SOFTHSM_LIB=/usr/lib/softhsm/libsofthsm2.so
WORKDIR /src/hsm
CMD ["sh", "-c", "dpkg-query -W softhsm2 && go vet . && go test -count=1 -v ."]
