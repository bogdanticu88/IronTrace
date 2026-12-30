FROM alpine:3.23
RUN apk add --no-cache jq
USER 65534:65534
ENTRYPOINT ["/usr/bin/jq"]
