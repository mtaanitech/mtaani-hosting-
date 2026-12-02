Files in this folder replace the same names in your project:
  - package.json  (uses pg instead of mongodb, Node 20)
  - db.js         (Postgres storage, table mh_docs is created automatically)

server.js needs two small edits (see the chat message):
  1. /api/health: persistentDb: db.mode() !== 'json',
  2. startup log line: Database: Postgres when db.mode() === 'postgres'

Render:
  - Add env DATABASE_URL = Internal Database URL of your Render Postgres
  - Remove MONGODB_URI
  - Clear build cache & deploy
