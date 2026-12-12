# Backend do Drx
- `schema.sql`: tabelas, RLS e funções.
- `functions/chat/index.ts`: Edge Function (chat, vídeo, sites, conectores). Deploy: `supabase functions deploy chat`.
- Secret obrigatório: `GEMINI_API_KEY`. Opcional: `GEMINI_MODEL`.
