FROM python:3.12-slim
WORKDIR /app
COPY analizar.py tecnicas.py ./
COPY panel.py ./
EXPOSE 8080
ENTRYPOINT ["python", "panel.py"]

