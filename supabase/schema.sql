-- Esquema do Drx (Supabase). Aplicar no SQL Editor de um projeto novo.
create table public.profiles (id uuid primary key references auth.users(id) on delete cascade, email text not null, role text not null default 'user' check (role in ('user','admin')), tokens bigint not null default 100000, created_at timestamptz not null default now());
create table public.conversations (id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id) on delete cascade, title text not null default 'Nova conversa', busy_until timestamptz, created_at timestamptz not null default now());
create table public.messages (id uuid primary key default gen_random_uuid(), conversation_id uuid not null references public.conversations(id) on delete cascade, role text not null check (role in ('user','assistant')), content text not null default '', image_url text, created_at timestamptz not null default now());
create table public.teachings (id uuid primary key default gen_random_uuid(), kind text not null default 'rule' check (kind in ('rule','correction','example')), content text not null, active boolean not null default true, created_by uuid references public.profiles(id) on delete set null, created_at timestamptz not null default now());
create table public.connectors (id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id) on delete cascade, provider text not null check (provider in ('github','supabase')), label text, token_enc text not null, created_at timestamptz not null default now(), unique (user_id, provider));
create index on public.conversations(user_id, created_at desc);
create index on public.messages(conversation_id, created_at);
create or replace function public.is_admin() returns boolean language sql stable security definer set search_path = public as $$ select exists(select 1 from public.profiles where id = auth.uid() and role = 'admin'); $$;
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$ begin insert into public.profiles(id, email, role) values (new.id, new.email, case when not exists(select 1 from public.profiles) then 'admin' else 'user' end); return new; end; $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
create or replace function public.admin_set_tokens(target_user uuid, new_amount bigint) returns void language plpgsql security definer set search_path = public as $$ begin if not public.is_admin() then raise exception 'not allowed'; end if; update public.profiles set tokens = greatest(0, new_amount) where id = target_user; end; $$;
revoke all on function public.admin_set_tokens(uuid,bigint) from public, anon; grant execute on function public.admin_set_tokens(uuid,bigint) to authenticated;
revoke all on function public.is_admin() from public, anon; grant execute on function public.is_admin() to authenticated;
alter table public.profiles enable row level security; alter table public.conversations enable row level security; alter table public.messages enable row level security; alter table public.teachings enable row level security; alter table public.connectors enable row level security;
create policy "profiles_select" on public.profiles for select to authenticated using (id = auth.uid() or public.is_admin());
create policy "conv_all" on public.conversations for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "msg_select" on public.messages for select to authenticated using (exists(select 1 from public.conversations c where c.id = conversation_id and c.user_id = auth.uid()));
create policy "msg_delete" on public.messages for delete to authenticated using (exists(select 1 from public.conversations c where c.id = conversation_id and c.user_id = auth.uid()));
create policy "teach_admin" on public.teachings for all to authenticated using (public.is_admin()) with check (public.is_admin());
-- connectors: sem policies (só a Edge Function com service role acessa)
insert into storage.buckets(id, name, public) values ('chat-images','chat-images', false) on conflict do nothing;
