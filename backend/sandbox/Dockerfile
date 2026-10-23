FROM python:3.11-alpine
RUN apk add --no-cache nodejs npm bash
WORKDIR /app
COPY runner.py /app/runner.py
RUN chmod +x /app/runner.py
# Create non-root user for safer execution
RUN addgroup -S runner && adduser -S runner -G runner
USER runner
ENTRYPOINT ["python","/app/runner.py"]

