FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends samba samba-common-bin \
 && rm -rf /var/lib/apt/lists/*
COPY smb.conf /etc/samba/smb.conf
RUN mkdir -p /share && printf 'lab\n' > /share/flag.txt \
 && useradd -M -s /usr/sbin/nologin lab \
 && (printf 'labpass\nlabpass\n' | smbpasswd -a -s lab)
EXPOSE 445
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
