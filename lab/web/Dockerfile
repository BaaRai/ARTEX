FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
RUN mkdir -p /data && python -c "import app; app.init_db()"
EXPOSE 5000
CMD ["python", "app.py"]
