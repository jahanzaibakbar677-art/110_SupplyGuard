# Intentionally insecure fixture: root user, a secret-named variable, SSH port, no health check.
# FROM scratch so it builds with no registry access. It is for scanning, not for running.
FROM scratch
ENV API_TOKEN=changeme
COPY site-packages /usr/lib/python3/site-packages
COPY app.py /app/app.py
EXPOSE 22
CMD ["/app/app.py"]
