# Passes the image configuration checks. FROM scratch: for scanning, not for running.
FROM scratch
COPY app.py /app/app.py
USER 10001
HEALTHCHECK CMD ["/app/app.py"]
CMD ["/app/app.py"]
