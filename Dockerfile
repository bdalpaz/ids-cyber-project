# ============================================================
# [Sprint 5] Imagem do motor WAF/IDS S.I.M.
# Leve: Node Alpine + apenas as dependencias de producao.
# ============================================================
FROM node:20-alpine

WORKDIR /app

# Instala dependencias primeiro (melhor cache de build)
COPY package.json package-lock.json* ./
RUN npm install --omit=dev

# Copia o restante do projeto
COPY . .

# Garante o diretorio de persistencia
RUN mkdir -p data

EXPOSE 3000

CMD ["node", "server.js"]