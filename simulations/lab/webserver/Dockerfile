FROM python:3.12-alpine
WORKDIR /srv
COPY payload.sh /srv/payload.sh
CMD ["python", "-m", "http.server", "8080", "--directory", "/srv"]
