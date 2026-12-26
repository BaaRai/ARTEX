FROM python:3.11-slim
RUN pip install --no-cache-dir dnslib==0.9.25
COPY server.py /server.py
EXPOSE 53/udp
CMD ["python", "/server.py"]
