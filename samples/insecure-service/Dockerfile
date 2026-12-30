# Intentionally insecure fixture
FROM python:latest
ENV API_TOKEN=changeme
ADD . /app
EXPOSE 22
CMD ["python", "/app/app.py"]
