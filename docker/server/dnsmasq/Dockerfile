FROM alpine:latest

RUN apk add --no-cache dnsmasq

COPY dnsmasq.conf /etc/dnsmasq.conf

# Expose the standard DNS ports (TCP and UDP) and DHCP server port
# EXPOSE 53/udp
# EXPOSE 53/tcp
# EXPOSE 67/udp

# Set the command to run dnsmasq in the foreground
# --keep-in-foreground: Prevents dnsmasq from forking into the background.
# --log-facility=-: Logs to stderr, which is the standard for Docker containers.
# --conf-file=/etc/dnsmasq.conf: Specifies the configuration file to use.
CMD ["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--conf-file=/etc/dnsmasq.conf"]
