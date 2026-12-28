FROM python:3.12-slim

WORKDIR /srv/mcp-guard

RUN groupadd -r guard && useradd -r -g guard guard

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY policies/ ./policies/

USER guard
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
