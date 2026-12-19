FROM python:3.12-slim
WORKDIR /app
COPY app.py /app/app.py
RUN mkdir -p /app/logs
EXPOSE 8080
CMD ["python", "/app/app.py"]
