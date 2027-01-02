# Multi-stage Dockerfile: serves BOTH the React+Vite frontend and the FastAPI backend
# (YARA, pefile, pyelftools, Capstone, Unicorn) from a single URL with zero CORS issues.

FROM node:22-slim AS frontend-builder
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.js ./
COPY src ./src
# Build frontend to call /api/v1/* on the exact same origin as the webpage.
ENV VITE_API_BASE_URL=""
ENV VITE_SAME_ORIGIN_API="true"
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app/backend
COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY backend/app ./app
COPY backend/rules ./rules
COPY --from=frontend-builder /web/dist /app/dist

# Render, Railway, Fly.io, and Cloud Run all pass PORT dynamically (default 8000).
ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
