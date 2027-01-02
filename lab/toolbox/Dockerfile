FROM python:3.11-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates unzip git build-essential \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz \
      | tar -xz -C /usr/local/bin ffuf \
 && curl -fsSL -o /tmp/nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.3.5/nuclei_3.3.5_linux_amd64.zip \
 && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin \
 && rm /tmp/nuclei.zip \
 && chmod +x /usr/local/bin/ffuf /usr/local/bin/nuclei
RUN pip install --no-cache-dir \
      sqlmap impacket bloodhound pytest flask \
      git+https://github.com/Pennyw0rth/NetExec.git@v1.6.0
RUN pip install --no-cache-dir --force-reinstall --no-deps "impacket==0.13.0"
RUN nuclei -update-templates -silent || true
RUN mkdir -p /opt/wordlists
WORKDIR /skills
CMD ["sleep", "infinity"]
