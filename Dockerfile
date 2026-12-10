FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV LAB_HOST=0.0.0.0 LAB_PORT=5001
CMD ["python", "-m", "lab.app"]
