# 🛡️ CyberSec Daily Briefing

Bot de inteligencia de ciberseguridad que recopila automáticamente CVEs críticos, exploits activos y noticias relevantes cada día y los envía formateados a un chat privado de Telegram.

---

## Arquitectura

El proyecto consta de dos contenedores Docker que se comunican por red interna:

```
┌─────────────────────────────────────────────────────┐
│                   Docker network                     │
│                                                      │
│   ┌──────────────┐        ┌──────────────────────┐  │
│   │   n8n        │──HTTP──│  scraper (Python)    │  │
│   │  :5678       │        │  :8080/scrape        │  │
│   └──────┬───────┘        └──────────────────────┘  │
│          │                                           │
└──────────┼───────────────────────────────────────────┘
           │ Telegram Bot API
           ▼
      📱 Telegram
```

**Contenedor `n8n`** — imagen oficial `n8nio/n8n:latest` sin modificar. Orquesta el flujo: dispara el scraper a las 08:00, recibe el JSON y envía los mensajes a Telegram.

**Contenedor `scraper`** — imagen `python:3.12-slim` con un servidor HTTP mínimo (stdlib, sin frameworks) que expone el endpoint `GET /scrape`. Al recibir la petición lanza el scraper, construye el JSON y lo devuelve. No está expuesto al exterior, solo es accesible desde n8n por nombre de servicio.

---

## Estructura de archivos

```
cybersec-n8n/
├── docker-compose.yml          # Orquestación de los dos contenedores
├── Dockerfile                  # Imagen del scraper (python:3.12-slim)
├── cybersec-scraper-n8n.json   # Workflow de n8n (importar manualmente)
└── scripts/
    ├── cybersec_scraper.py     # Lógica de scraping y formateo
    └── server.py               # Servidor HTTP que envuelve el scraper
```

---

## Cómo funciona el scraper

`cybersec_scraper.py` consulta cuatro fuentes en cada ejecución y devuelve las noticias ordenadas de mayor a menor criticidad:

| Fuente | Método | Contenido | Ventana |
|--------|--------|-----------|---------|
| NVD NIST API | REST API oficial | CVEs con CVSS ≥ 7.0 | Últimas 48h |
| CISA KEV | JSON público | Vulnerabilidades activamente explotadas | Últimas 48h |
| BleepingComputer | RSS feed | Brechas, ransomware, malware | Últimas 48h |
| The Hacker News | RSS feed | Vulnerabilidades y noticias generales | Últimas 48h |

Cada noticia incluye: tipo, criticidad (CRÍTICA / ALTA / MEDIA), resumen, CVE ID, CVSS, sistemas afectados, recomendación y enlace a la fuente original.

`server.py` envuelve el scraper en un servidor HTTP mínimo (usando solo `http.server` de stdlib). Si el mensaje resultante supera los 4096 caracteres de Telegram, la función `split_message()` lo divide respetando los bloques de cada noticia — nunca corta una noticia por la mitad.

---

## Workflow de n8n

El fichero `cybersec-scraper-n8n.json` contiene el workflow con 6 nodos:

```
⏰ Schedule Trigger (08:00)
        │
        ▼
🐍 HTTP Request → http://scraper:8080/scrape
        │
        ├──────────────────────────┐
        ▼                          ▼
✂️ Split Message Chunks     🚨 IF criticas > 0
        │                          │
        ▼                    (true)▼
📱 Telegram (cada chunk)   🔴 Telegram (alerta crítica)
```

El nodo **Split Message Chunks** itera sobre el array `mensajes` del JSON y envía un mensaje de Telegram por cada chunk, evitando el límite de 4096 caracteres.

El nodo **IF** comprueba si hay alertas de criticidad CRÍTICA y, si es así, envía un segundo mensaje de alerta urgente independiente del informe principal.

---

## Puesta en marcha

### 1. Prerequisitos

- Docker Desktop (Windows/Mac) o Docker Engine + Compose (Linux)
- Un bot de Telegram creado con @BotFather

### 2. Copiar los archivos

Coloca los archivos respetando la estructura de carpetas indicada arriba. Crea la carpeta `scripts/` manualmente si es necesario.

### 3. Cambiar la contraseña de n8n

Edita `docker-compose.yml`:
```yaml
N8N_BASIC_AUTH_PASSWORD=cybersec2024   # ← cambia esto
```

### 4. Levantar los contenedores

```bash
docker compose up -d --build
```

La primera vez tarda ~2 minutos porque construye la imagen del scraper. Las siguientes veces arranca en segundos.

### 5. Acceder a n8n

```
http://localhost:5678
usuario: admin
password: (la que configuraste)
```

### 6. Importar el workflow

Workflows → **Import from file** → selecciona `cybersec-scraper-n8n.json`

### 7. Configurar credenciales de Telegram

Settings → Credentials → **New Credential** → Telegram API → pega el token de tu bot.

Asigna esa credencial en los nodos `📱 Send Chunk to Telegram` y `🔴 Critical Alert Ping`.

### 8. Añadir la variable TELEGRAM_CHAT_ID

Settings → Variables → **Add Variable**:
```
Key:   TELEGRAM_CHAT_ID
Value: 123456789        ← tu chat ID numérico, sin comillas
```

Para obtener el Chat ID:
1. Escríbele cualquier mensaje a tu bot en Telegram
2. Abre en el navegador: `https://api.telegram.org/bot<TOKEN>/getUpdates`
3. Copia el valor de `"chat": {"id": XXXXXXX}`

### 9. Probar el workflow

Abre el nodo `🐍 Call Scraper API` → **Execute step**. Si el OUTPUT devuelve JSON con noticias, todo funciona.

### 10. Activar

Toggle **Active** en la esquina superior derecha. El briefing llegará cada día a las 08:00.

---

## Comandos útiles

```bash
# Ver logs de n8n en tiempo real
docker compose logs -f n8n

# Ver logs del scraper
docker compose logs -f scraper

# Probar el endpoint del scraper directamente
docker exec cybersec-n8n wget -qO- http://scraper:8080/scrape

# Reconstruir tras cambios en el script
docker compose up -d --build

# Parar todo
docker compose down

# Parar y eliminar volúmenes (borra workflows y credenciales de n8n)
docker compose down -v
```

---

## Variables de configuración del scraper

Se pueden ajustar al inicio de `cybersec_scraper.py`:

| Variable | Valor por defecto | Descripción |
|----------|-------------------|-------------|
| `CVSS_MIN` | `7.0` | Puntuación mínima para incluir un CVE |
| `MAX_CVES` | `5` | Máximo de CVEs de NVD por ejecución |
| `MAX_CISA` | `3` | Máximo de entradas de CISA KEV |
| `MAX_NEWS` | `4` | Máximo de noticias RSS en total |
| `LOOKBACK_HOURS` | `48` | Ventana de tiempo hacia atrás |