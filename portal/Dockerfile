FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /lab

COPY requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY portal portal
COPY datasets datasets

EXPOSE 8000

CMD ["python", "-m", "portal.app.main"]

