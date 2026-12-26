FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba samba-common-bin smbclient krb5-user dnsutils \
 && rm -rf /var/lib/apt/lists/*
COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && mkdir -p /share \
 && printf 'faturamento Q3\n' > /share/financeiro.txt
EXPOSE 445
ENTRYPOINT ["/entrypoint.sh"]
