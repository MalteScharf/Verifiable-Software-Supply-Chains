# Baseline-Variante: mutabler Basis-Image-Tag, ungepinnte Dependency Resolution
FROM node:20-alpine
 
WORKDIR /app
 
COPY package.json .npmrc ./
RUN npm install
 
COPY server.js ./
 
EXPOSE 3000
  
CMD ["node", "server.js"]