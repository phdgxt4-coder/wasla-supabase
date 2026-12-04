-- وصلة على Supabase: ملف الجداول والصلاحيات. شغّله مرة واحدة في SQL Editor في مشروعك الجديد.
-- Wasla on Supabase: tables, row level security, functions, storage buckets. Run once on a fresh project.
-- Chat text is end-to-end encrypted in the browser. The server only stores ciphertext for private messages.

-- ---------- tables ----------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),
  name text not null,
  avatar text,
  cover text,
  pub_key text,
  email text,
  is_private boolean not null default false,
  created_at bigint not null
);

create table if not exists public.user_keys (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  wrapped_key text not null
);

create table if not exists public.contacts (
  user_id uuid not null references public.profiles(id) on delete cascade,
  contact_id uuid not null references public.profiles(id) on delete cascade,
  created_at bigint not null,
  primary key (user_id, contact_id)
);

create table if not exists public.messages (
  id bigint generated always as identity primary key,
  cid text,
  from_id uuid not null references public.profiles(id) on delete cascade,
  to_id uuid not null references public.profiles(id) on delete cascade,
  text text not null,
  kind text not null default 'text',
  file text,
  enc boolean not null default false,
  reply_to bigint,
  status text not null default 'sent',
  ts bigint not null,
  edited_at bigint,
  deleted_at bigint,
  expires_at bigint,
  unique (from_id, cid)
);
alter table public.messages replica identity full;
create index if not exists messages_pair_idx on public.messages (least(from_id, to_id), greatest(from_id, to_id), id);

create table if not exists public.message_likes (
  message_id bigint not null references public.messages(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  primary key (message_id, user_id)
);

create table if not exists public.message_reactions (
  message_id bigint not null references public.messages(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  emoji text not null,
  primary key (message_id, user_id, emoji)
);

create table if not exists public.chat_timers (
  lo_id uuid not null references public.profiles(id) on delete cascade,
  hi_id uuid not null references public.profiles(id) on delete cascade,
  seconds int not null default 0,
  primary key (lo_id, hi_id)
);

create table if not exists public.blocks (
  blocker_id uuid not null references public.profiles(id) on delete cascade,
  blocked_id uuid not null references public.profiles(id) on delete cascade,
  primary key (blocker_id, blocked_id)
);

create table if not exists public.follows (
  follower_id uuid not null references public.profiles(id) on delete cascade,
  followee_id uuid not null references public.profiles(id) on delete cascade,
  primary key (follower_id, followee_id)
);

create table if not exists public.follow_requests (
  requester_id uuid not null references public.profiles(id) on delete cascade,
  target_id uuid not null references public.profiles(id) on delete cascade,
  created_at bigint not null,
  primary key (requester_id, target_id)
);

create table if not exists public.reports (
  id bigint generated always as identity primary key,
  reporter_id uuid not null references public.profiles(id) on delete cascade,
  target_id uuid not null references public.profiles(id) on delete cascade,
  reason text,
  created_at bigint not null
);

create table if not exists public.posts (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null default 'text',
  body text not null default '',
  file text,
  created_at bigint not null
);

create table if not exists public.post_likes (
  post_id bigint not null references public.posts(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  primary key (post_id, user_id)
);

create table if not exists public.post_comments (
  id bigint generated always as identity primary key,
  post_id bigint not null references public.posts(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  body text not null,
  created_at bigint not null
);

create table if not exists public.comment_likes (
  comment_id bigint not null references public.post_comments(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  primary key (comment_id, user_id)
);

create table if not exists public.stories (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  file text not null,
  created_at bigint not null,
  expires_at bigint not null
);

create table if not exists public.notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  actor_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null,
  ref_id bigint,
  read boolean not null default false,
  created_at bigint not null
);

-- ---------- row level security ----------
-- Clients never read these tables directly except the few rows below. Everything else goes through the functions.
alter table public.profiles enable row level security;
alter table public.user_keys enable row level security;
alter table public.contacts enable row level security;
alter table public.messages enable row level security;
alter table public.message_likes enable row level security;
alter table public.message_reactions enable row level security;
alter table public.chat_timers enable row level security;
alter table public.blocks enable row level security;
alter table public.follows enable row level security;
alter table public.follow_requests enable row level security;
alter table public.reports enable row level security;
alter table public.posts enable row level security;
alter table public.post_likes enable row level security;
alter table public.post_comments enable row level security;
alter table public.comment_likes enable row level security;
alter table public.stories enable row level security;
alter table public.notifications enable row level security;

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to authenticated using (true);
-- The linked real email is private: clients can read every column except email.
revoke select on public.profiles from anon, authenticated;
grant select (id, username, name, avatar, cover, pub_key, is_private, created_at) on public.profiles to authenticated;

drop policy if exists messages_read on public.messages;
create policy messages_read on public.messages for select to authenticated
  using (from_id = auth.uid() or to_id = auth.uid());

drop policy if exists notifications_read on public.notifications;
create policy notifications_read on public.notifications for select to authenticated
  using (user_id = auth.uid());

-- ---------- helpers ----------
create or replace function public.is_contact(a uuid, b uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from contacts where user_id = a and contact_id = b);
$$;

create or replace function public.is_blocked(a uuid, b uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from blocks where (blocker_id = a and blocked_id = b) or (blocker_id = b and blocked_id = a));
$$;

create or replace function public.is_following(a uuid, b uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from follows where follower_id = a and followee_id = b);
$$;

create or replace function public.need_user() returns uuid
language plpgsql stable security definer set search_path = public as $$
declare u uuid := auth.uid();
begin
  if u is null then raise exception 'not_signed_in'; end if;
  if not exists (select 1 from profiles where id = u) then raise exception 'no_profile'; end if;
  return u;
end $$;

-- Message as the app expects it (usernames, not ids).
create or replace function public.msg_json(p_id bigint) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'id', m.id, 'cid', m.cid,
    'from', fu.username, 'to', tu.username,
    'text', case when m.deleted_at is not null then '' else m.text end,
    'ts', m.ts, 'status', m.status, 'kind', coalesce(m.kind, 'text'),
    'voice', case when m.file is not null and m.deleted_at is null then '/api/voice/' || m.file else null end,
    'enc', m.enc,
    'likes', (select count(*) from message_likes l where l.message_id = m.id),
    'liked', exists (select 1 from message_likes l where l.message_id = m.id and l.user_id = auth.uid()),
    'replyTo', m.reply_to,
    'edited', m.edited_at is not null,
    'deleted', m.deleted_at is not null,
    'expiresAt', m.expires_at,
    'reactions', case when m.deleted_at is not null then '[]'::jsonb else coalesce((
        select jsonb_agg(jsonb_build_object('emoji', r.emoji, 'count', r.n, 'mine', r.mine) order by r.emoji)
        from (select emoji, count(*) n, bool_or(user_id = auth.uid()) mine from message_reactions where message_id = m.id group by emoji) r
      ), '[]'::jsonb) end
  )
  from messages m
  join profiles fu on fu.id = m.from_id
  join profiles tu on tu.id = m.to_id
  where m.id = p_id
    and (m.from_id = auth.uid() or m.to_id = auth.uid());
$$;

-- ---------- account ----------
create or replace function public.create_profile(p_username text, p_pub text, p_wrapped text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := auth.uid(); uname text := lower(trim(p_username));
begin
  if u is null then raise exception 'not_signed_in'; end if;
  if uname !~ '^[a-z0-9_]{3,20}$' then raise exception 'bad_username'; end if;
  if uname in ('admin', 'system', 'wasla_bot') then raise exception 'username_taken'; end if;
  if exists (select 1 from profiles where username = uname) then raise exception 'username_taken'; end if;
  insert into profiles (id, username, name, pub_key, created_at) values (u, uname, uname, p_pub, (extract(epoch from now()) * 1000)::bigint);
  if p_wrapped is not null then insert into user_keys (user_id, wrapped_key) values (u, p_wrapped); end if;
  return me_json();
end $$;

create or replace function public.me_json() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'username', p.username, 'name', p.name, 'emailLinked', p.email is not null,
    'keys', case when p.pub_key is not null and k.wrapped_key is not null
      then jsonb_build_object('publicKey', p.pub_key::jsonb, 'wrapped', k.wrapped_key::jsonb) else null end)
  from profiles p left join user_keys k on k.user_id = p.id
  where p.id = auth.uid();
$$;

create or replace function public.set_keys(p_pub text, p_wrapped text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public.need_user();
begin
  if exists (select 1 from profiles where id = u and pub_key is not null) then raise exception 'keys_exist'; end if;
  update profiles set pub_key = p_pub where id = u;
  insert into user_keys (user_id, wrapped_key) values (u, p_wrapped)
    on conflict (user_id) do update set wrapped_key = excluded.wrapped_key;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.get_keys(p_username text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('publicKey', pub_key::jsonb) from profiles where username = lower(p_username);
$$;

create or replace function public.set_linked_email(p_email text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public.need_user();
begin
  update profiles set email = lower(p_email) where id = u;
  return jsonb_build_object('emailLinked', true);
end $$;

create or replace function public.delete_me() returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public.need_user();
begin
  delete from auth.users where id = u;   -- cascades to profiles and everything linked to them
  return jsonb_build_object('ok', true);
end $$;

-- ---------- contacts and search ----------
create or replace function public.search_users(p_q text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user(); q text := lower(coalesce(p_q, ''));
begin
  if char_length(q) < 2 then return '{"users":[]}'::jsonb; end if;
  return jsonb_build_object('users', coalesce((
    select jsonb_agg(jsonb_build_object('username', p.username, 'name', p.name,
      'isContact', public.is_contact(me, p.id), 'following', public.is_following(me, p.id)) order by p.username)
    from (select * from profiles where id <> me and username like '%' || replace(replace(q, '\', '\\'), '%', '\%') || '%' and not public.is_blocked(me, id) limit 20) p
  ), '[]'::jsonb));
end $$;

create or replace function public.add_contact(p_username text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other profiles%rowtype;
begin
  select * into other from profiles where username = lower(trim(p_username));
  if not found then raise exception 'user_not_found'; end if;
  if other.id = me then raise exception 'self'; end if;
  insert into contacts (user_id, contact_id, created_at) values (me, other.id, (extract(epoch from now()) * 1000)::bigint) on conflict do nothing;
  insert into contacts (user_id, contact_id, created_at) values (other.id, me, (extract(epoch from now()) * 1000)::bigint) on conflict do nothing;
  return jsonb_build_object('contact', jsonb_build_object('username', other.username, 'name', other.name, 'isBot', false));
end $$;

create or replace function public.list_contacts() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  return jsonb_build_object('contacts', coalesce((
    select jsonb_agg(c order by c->>'username') from (
      select jsonb_build_object(
        'username', p.username, 'name', p.name, 'isBot', false,
        'unread', (select count(*) from messages m where m.from_id = p.id and m.to_id = me and m.status <> 'read'),
        'last', (select jsonb_build_object('text', case when m.enc then '' else m.text end, 'ts', m.ts,
                   'mine', m.from_id = me, 'status', m.status, 'enc', m.enc, 'kind', m.kind)
                 from messages m where ((m.from_id = me and m.to_id = p.id) or (m.from_id = p.id and m.to_id = me))
                   and m.deleted_at is null order by m.id desc limit 1)
      ) as c
      from contacts k join profiles p on p.id = k.contact_id where k.user_id = me
    ) x), '[]'::jsonb));
end $$;

-- ---------- chat ----------
create or replace function public.chat_messages(p_with text, p_before bigint, p_limit int) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid; lim int := least(100, greatest(1, coalesce(p_limit, 50)));
begin
  select id into other from profiles where username = lower(p_with);
  if other is null then raise exception 'user_not_found'; end if;
  return jsonb_build_object(
    'messages', coalesce((
      select jsonb_agg(public.msg_json(x.id) order by x.id) from (
        select m.id from messages m
        where ((m.from_id = me and m.to_id = other) or (m.from_id = other and m.to_id = me))
          and m.id < coalesce(p_before, 9223372036854775807)
          and (m.expires_at is null or m.expires_at > (extract(epoch from now()) * 1000)::bigint)
        order by m.id desc limit lim) x
    ), '[]'::jsonb),
    'timer', coalesce((select seconds from chat_timers where lo_id = least(me, other) and hi_id = greatest(me, other)), 0));
end $$;

create or replace function public.send_message(p_to text, p_cid text, p_text text, p_kind text, p_file text, p_enc boolean, p_reply_to bigint)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  me uuid := public.need_user(); other profiles%rowtype; now_ms bigint := (extract(epoch from now()) * 1000)::bigint;
  secs int; newid bigint; txt text := coalesce(p_text, ''); kind text := coalesce(p_kind, 'text');
begin
  select * into other from profiles where username = lower(trim(p_to));
  if not found then raise exception 'not_contact'; end if;
  if not public.is_contact(me, other.id) then raise exception 'not_contact'; end if;
  if public.is_blocked(me, other.id) then raise exception 'blocked'; end if;
  if kind not in ('text', 'voice', 'photo') then raise exception 'bad_text'; end if;
  -- Private messages must be ciphertext (base64). Plain text is 1 to 500 characters.
  if p_enc then
    if char_length(txt) < 1 or char_length(txt) > 12000 or txt !~ '^[A-Za-z0-9+/=_-]+$' then raise exception 'bad_text'; end if;
  else
    if kind <> 'text' or char_length(trim(txt)) < 1 or char_length(txt) > 500 then raise exception 'bad_text'; end if;
  end if;
  -- Voice and photo files must be the sender's own uploads (file name starts with the sender id).
  if kind in ('voice', 'photo') then
    if p_file is null or split_part(p_file, '_', 1) <> me::text then raise exception 'bad_voice'; end if;
  end if;
  if p_reply_to is not null and not exists (select 1 from messages where id = p_reply_to and deleted_at is null
      and ((from_id = me and to_id = other.id) or (from_id = other.id and to_id = me))) then raise exception 'bad_reply'; end if;
  -- Same client id again: return the stored message, do not send twice.
  if p_cid is not null then
    select id into newid from messages where from_id = me and cid = p_cid;
    if newid is not null then return public.msg_json(newid); end if;
  end if;
  select coalesce(seconds, 0) into secs from chat_timers where lo_id = least(me, other.id) and hi_id = greatest(me, other.id);
  insert into messages (cid, from_id, to_id, text, kind, file, enc, reply_to, status, ts, expires_at)
    values (p_cid, me, other.id, txt, kind, p_file, coalesce(p_enc, false), p_reply_to, 'sent', now_ms,
      case when coalesce(secs, 0) > 0 then now_ms + secs * 1000 else null end)
    returning id into newid;
  insert into notifications (user_id, actor_id, kind, ref_id, created_at) values (other.id, me, 'message', newid, now_ms);
  return public.msg_json(newid);
end $$;

create or replace function public.edit_message(p_id bigint, p_text text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); m messages%rowtype;
begin
  select * into m from messages where id = p_id;
  if not found or m.from_id <> me then raise exception 'not_found'; end if;
  if m.deleted_at is not null then raise exception 'deleted'; end if;
  if m.kind <> 'text' then raise exception 'bad_text'; end if;
  if m.enc then
    if char_length(coalesce(p_text, '')) < 1 or char_length(p_text) > 12000 or p_text !~ '^[A-Za-z0-9+/=_-]+$' then raise exception 'bad_text'; end if;
  elsif char_length(trim(coalesce(p_text, ''))) < 1 or char_length(p_text) > 500 then raise exception 'bad_text'; end if;
  update messages set text = p_text, edited_at = (extract(epoch from now()) * 1000)::bigint where id = p_id;
  return public.msg_json(p_id);
end $$;

create or replace function public.delete_message(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if not exists (select 1 from messages where id = p_id and from_id = me) then raise exception 'not_found'; end if;
  update messages set deleted_at = (extract(epoch from now()) * 1000)::bigint, text = '' where id = p_id;
  delete from message_reactions where message_id = p_id;
  delete from message_likes where message_id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.react_message(p_id bigint, p_emoji text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if p_emoji not in ('👍', '❤️', '😂', '😮', '😢', '🙏') then raise exception 'bad_emoji'; end if;
  if not exists (select 1 from messages where id = p_id and deleted_at is null and (from_id = me or to_id = me)) then raise exception 'not_found'; end if;
  if exists (select 1 from message_reactions where message_id = p_id and user_id = me and emoji = p_emoji) then
    delete from message_reactions where message_id = p_id and user_id = me and emoji = p_emoji;  -- tap again to remove
  else
    delete from message_reactions where message_id = p_id and user_id = me;                      -- one reaction per person
    insert into message_reactions (message_id, user_id, emoji) values (p_id, me, p_emoji);
  end if;
  return jsonb_build_object('id', p_id, 'reactions', (msg_json(p_id))->'reactions');
end $$;

create or replace function public.like_message(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); liked boolean;
begin
  if not exists (select 1 from messages where id = p_id and deleted_at is null and (from_id = me or to_id = me)) then raise exception 'not_found'; end if;
  if exists (select 1 from message_likes where message_id = p_id and user_id = me) then
    delete from message_likes where message_id = p_id and user_id = me; liked := false;
  else
    insert into message_likes (message_id, user_id) values (p_id, me); liked := true;
  end if;
  return jsonb_build_object('liked', liked, 'likes', (select count(*) from message_likes where message_id = p_id));
end $$;

create or replace function public.set_timer(p_with text, p_seconds int) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid;
begin
  if p_seconds not in (0, 86400, 604800) then raise exception 'bad_timer'; end if;
  select id into other from profiles where username = lower(p_with);
  if other is null or not public.is_contact(me, other) then raise exception 'user_not_found'; end if;
  insert into chat_timers (lo_id, hi_id, seconds) values (least(me, other), greatest(me, other), p_seconds)
    on conflict (lo_id, hi_id) do update set seconds = excluded.seconds;
  return jsonb_build_object('seconds', p_seconds);
end $$;

create or replace function public.mark_read(p_with text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid;
begin
  select id into other from profiles where username = lower(p_with);
  if other is null then return jsonb_build_object('ok', true); end if;
  update messages set status = 'read' where from_id = other and to_id = me and status <> 'read';
  update notifications set read = true where user_id = me and actor_id = other and kind = 'message';
  return jsonb_build_object('ok', true);
end $$;

-- ---------- profiles, follows, blocks, reports ----------
create or replace function public.profile_get(p_username text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user(); u profiles%rowtype; isme boolean; blk boolean; blkme boolean; fol boolean; locked boolean; items jsonb;
begin
  select * into u from profiles where username = lower(p_username);
  if not found then raise exception 'user_not_found'; end if;
  isme := u.id = me;
  blk := not isme and exists (select 1 from blocks where blocker_id = me and blocked_id = u.id);
  blkme := not isme and not blk and exists (select 1 from blocks where blocker_id = u.id and blocked_id = me);
  fol := not isme and public.is_following(me, u.id);
  locked := not isme and u.is_private and not fol;
  if blk or blkme or locked then items := '[]'::jsonb;
  else items := public.feed_items(me, u.id, null, 30); end if;
  return jsonb_build_object(
    'profile', jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar, 'cover', u.cover,
      'posts', (select count(*) from posts where user_id = u.id), 'isMe', isme, 'joined', u.created_at,
      'followers', (select count(*) from follows where followee_id = u.id),
      'following', (select count(*) from follows where follower_id = u.id),
      'followed', fol, 'blocked', blk, 'private', u.is_private, 'locked', locked,
      'requested', not isme and not fol and exists (select 1 from follow_requests where requester_id = me and target_id = u.id)),
    'items', items);
end $$;

create or replace function public.feed_items(p_me uuid, p_only uuid, p_before bigint, p_limit int) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(x order by (x->>'id')::bigint desc), '[]'::jsonb) from (
    select jsonb_build_object('id', p.id, 'kind', p.kind, 'body', p.body, 'photo', p.file, 'ts', p.created_at,
      'author', jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar),
      'likes', (select count(*) from post_likes l where l.post_id = p.id),
      'liked', exists (select 1 from post_likes l where l.post_id = p.id and l.user_id = p_me),
      'comments', (select count(*) from post_comments c where c.post_id = p.id),
      'mine', p.user_id = p_me) as x
    from posts p join profiles u on u.id = p.user_id
    where (p_only is null or p.user_id = p_only)
      and (p_before is null or p.id < p_before)
      and not public.is_blocked(p_me, p.user_id)
      and (p.user_id = p_me or not u.is_private or public.is_following(p_me, p.user_id))
    order by p.id desc limit p_limit
  ) s;
$$;

create or replace function public.feed(p_before bigint, p_limit int) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('posts', public.feed_items(public.need_user(), null, p_before, least(30, greatest(1, coalesce(p_limit, 15)))));
$$;

create or replace function public.create_post(p_body text, p_kind text, p_file text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); newid bigint;
begin
  if p_kind = 'photo' then
    if p_file is null or split_part(p_file, '_', 1) <> me::text then raise exception 'bad_file'; end if;
    if char_length(coalesce(p_body, '')) > 200 then raise exception 'bad_text'; end if;
  else
    if char_length(trim(coalesce(p_body, ''))) < 1 or char_length(p_body) > 500 then raise exception 'bad_text'; end if;
  end if;
  insert into posts (user_id, kind, body, file, created_at)
    values (me, coalesce(p_kind, 'text'), coalesce(p_body, ''), p_file, (extract(epoch from now()) * 1000)::bigint)
    returning id into newid;
  return jsonb_build_object('post', (public.feed_items(me, null, newid + 1, 1)->0));
end $$;

create or replace function public.delete_post(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if not exists (select 1 from posts where id = p_id and user_id = me) then raise exception 'not_yours'; end if;
  delete from posts where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.like_post(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); owner uuid; liked boolean;
begin
  select user_id into owner from posts where id = p_id;
  if owner is null or public.is_blocked(me, owner) then raise exception 'not_found'; end if;
  if exists (select 1 from post_likes where post_id = p_id and user_id = me) then
    delete from post_likes where post_id = p_id and user_id = me; liked := false;
  else
    insert into post_likes (post_id, user_id) values (p_id, me); liked := true;
    if owner <> me then insert into notifications (user_id, actor_id, kind, ref_id, created_at) values (owner, me, 'like', p_id, (extract(epoch from now()) * 1000)::bigint); end if;
  end if;
  return jsonb_build_object('liked', liked, 'likes', (select count(*) from post_likes where post_id = p_id));
end $$;

create or replace function public.post_comments(p_id bigint) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if not exists (select 1 from posts where id = p_id) then raise exception 'not_found'; end if;
  return jsonb_build_object('comments', coalesce((
    select jsonb_agg(jsonb_build_object('id', c.id, 'body', c.body, 'ts', c.created_at,
      'author', jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar),
      'mine', c.user_id = me,
      'likes', (select count(*) from comment_likes l where l.comment_id = c.id),
      'liked', exists (select 1 from comment_likes l where l.comment_id = c.id and l.user_id = me)) order by c.id)
    from post_comments c join profiles u on u.id = c.user_id where c.post_id = p_id
  ), '[]'::jsonb));
end $$;

create or replace function public.add_comment(p_id bigint, p_body text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); newid bigint; owner uuid; body text := trim(coalesce(p_body, ''));
begin
  if char_length(body) < 1 or char_length(body) > 500 then raise exception 'bad_text'; end if;
  select user_id into owner from posts where id = p_id;
  if owner is null then raise exception 'not_found'; end if;
  insert into post_comments (post_id, user_id, body, created_at) values (p_id, me, body, (extract(epoch from now()) * 1000)::bigint) returning id into newid;
  if owner <> me then insert into notifications (user_id, actor_id, kind, ref_id, created_at) values (owner, me, 'comment', p_id, (extract(epoch from now()) * 1000)::bigint); end if;
  return jsonb_build_object('comment', jsonb_build_object('id', newid, 'body', body, 'ts', (extract(epoch from now()) * 1000)::bigint,
    'author', (select jsonb_build_object('username', username, 'name', name, 'avatar', avatar) from profiles where id = me), 'mine', true));
end $$;

create or replace function public.delete_comment(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if not exists (select 1 from post_comments where id = p_id and user_id = me) then raise exception 'not_yours'; end if;
  delete from post_comments where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.like_comment(p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); liked boolean;
begin
  if not exists (select 1 from post_comments where id = p_id) then raise exception 'not_found'; end if;
  if exists (select 1 from comment_likes where comment_id = p_id and user_id = me) then
    delete from comment_likes where comment_id = p_id and user_id = me; liked := false;
  else
    insert into comment_likes (comment_id, user_id) values (p_id, me); liked := true;
  end if;
  return jsonb_build_object('liked', liked, 'likes', (select count(*) from comment_likes where comment_id = p_id));
end $$;

create or replace function public.set_avatar(p_kind text, p_file text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  if split_part(p_file, '_', 1) <> me::text then raise exception 'bad_file'; end if;
  if p_kind = 'cover' then update profiles set cover = p_file where id = me;
  else update profiles set avatar = p_file where id = me; end if;
  return jsonb_build_object('ok', true, 'url', p_file);
end $$;

create or replace function public.add_story(p_file text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); now_ms bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  if split_part(p_file, '_', 1) <> me::text then raise exception 'bad_file'; end if;
  insert into stories (user_id, file, created_at, expires_at) values (me, p_file, now_ms, now_ms + 86400000);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.stories_list() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user(); now_ms bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  return jsonb_build_object('stories', coalesce((
    select jsonb_agg(g order by (g->>'mine')::boolean desc) from (
      select jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar,
        'mine', u.id = me,
        'items', jsonb_agg(jsonb_build_object('id', s.id, 'url', s.file, 'ts', s.created_at, 'expiresAt', s.expires_at) order by s.created_at)) as g
      from stories s join profiles u on u.id = s.user_id
      where s.expires_at > now_ms and not public.is_blocked(me, u.id)
        and (u.id = me or not u.is_private or public.is_following(me, u.id))
      group by u.id, u.username, u.name, u.avatar
    ) x), '[]'::jsonb));
end $$;

create or replace function public.follow_toggle(p_username text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other profiles%rowtype; now_ms bigint := (extract(epoch from now()) * 1000)::bigint; state text;
begin
  select * into other from profiles where username = lower(p_username);
  if not found or other.id = me then raise exception 'not_found'; end if;
  if public.is_blocked(me, other.id) then raise exception 'blocked'; end if;
  if public.is_following(me, other.id) then
    delete from follows where follower_id = me and followee_id = other.id; state := 'none';
  elsif exists (select 1 from follow_requests where requester_id = me and target_id = other.id) then
    delete from follow_requests where requester_id = me and target_id = other.id; state := 'none';
  elsif other.is_private then
    insert into follow_requests (requester_id, target_id, created_at) values (me, other.id, now_ms) on conflict do nothing;
    insert into notifications (user_id, actor_id, kind, ref_id, created_at) values (other.id, me, 'follow_request', null, now_ms);
    state := 'requested';
  else
    insert into follows (follower_id, followee_id) values (me, other.id) on conflict do nothing;
    insert into notifications (user_id, actor_id, kind, ref_id, created_at) values (other.id, me, 'follow', null, now_ms);
    state := 'followed';
  end if;
  return jsonb_build_object('followed', state = 'followed', 'requested', state = 'requested',
    'followers', (select count(*) from follows where followee_id = other.id));
end $$;

create or replace function public.block_toggle(p_username text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid; blocked boolean;
begin
  select id into other from profiles where username = lower(p_username);
  if other is null or other = me then raise exception 'not_found'; end if;
  if exists (select 1 from blocks where blocker_id = me and blocked_id = other) then
    delete from blocks where blocker_id = me and blocked_id = other; blocked := false;
  else
    insert into blocks (blocker_id, blocked_id) values (me, other) on conflict do nothing;
    delete from follows where (follower_id = me and followee_id = other) or (follower_id = other and followee_id = me);
    delete from contacts where (user_id = me and contact_id = other) or (user_id = other and contact_id = me);
    blocked := true;
  end if;
  return jsonb_build_object('blocked', blocked);
end $$;

create or replace function public.report_user(p_username text, p_reason text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid;
begin
  select id into other from profiles where username = lower(p_username);
  if other is null then raise exception 'not_found'; end if;
  insert into reports (reporter_id, target_id, reason, created_at) values (me, other, left(coalesce(p_reason, ''), 300), (extract(epoch from now()) * 1000)::bigint);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.set_privacy(p_private boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  update profiles set is_private = p_private where id = me;
  return jsonb_build_object('private', p_private);
end $$;

create or replace function public.follow_requests_list() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  return jsonb_build_object('requests', coalesce((
    select jsonb_agg(jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar, 'ts', r.created_at) order by r.created_at desc)
    from follow_requests r join profiles u on u.id = r.requester_id where r.target_id = me), '[]'::jsonb));
end $$;

create or replace function public.answer_follow_request(p_username text, p_approve boolean) returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user(); other uuid;
begin
  select id into other from profiles where username = lower(p_username);
  if other is null or not exists (select 1 from follow_requests where requester_id = other and target_id = me) then raise exception 'not_found'; end if;
  delete from follow_requests where requester_id = other and target_id = me;
  if p_approve then insert into follows (follower_id, followee_id) values (other, me) on conflict do nothing; end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- notifications ----------
create or replace function public.notifications_list() returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  return jsonb_build_object(
    'unread', (select count(*) from notifications where user_id = me and not read),
    'items', coalesce((
      select jsonb_agg(jsonb_build_object('id', n.id, 'kind', n.kind, 'refId', n.ref_id, 'read', n.read, 'ts', n.created_at,
        'actor', jsonb_build_object('username', u.username, 'name', u.name, 'avatar', u.avatar)) order by n.id desc)
      from (select * from notifications where user_id = me order by id desc limit 50) n join profiles u on u.id = n.actor_id
    ), '[]'::jsonb));
end $$;

create or replace function public.notifications_read() returns jsonb
language plpgsql security definer set search_path = public as $$
declare me uuid := public.need_user();
begin
  update notifications set read = true where user_id = me and not read;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.update_wrapped_key(p_wrapped text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public.need_user();
begin
  insert into user_keys (user_id, wrapped_key) values (u, p_wrapped)
    on conflict (user_id) do update set wrapped_key = excluded.wrapped_key;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- grants ----------
revoke execute on all functions in schema public from public, anon;
grant execute on all functions in schema public to authenticated;
grant execute on function public.get_keys(text) to authenticated;

-- ---------- realtime ----------
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin alter publication supabase_realtime add table public.messages; exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.notifications; exception when duplicate_object then null; end;
  end if;
end $$;

-- ---------- storage: private buckets for photos and voice notes ----------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
  values ('voice', 'voice', false, 5242880, null)
  on conflict (id) do update set file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
  values ('media', 'media', false, 5242880, array['image/jpeg', 'image/png', 'image/gif', 'image/webp'])
  on conflict (id) do update set file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists wasla_media_insert on storage.objects;
create policy wasla_media_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'media' and split_part(name, '_', 1) = auth.uid()::text);
drop policy if exists wasla_media_read on storage.objects;
create policy wasla_media_read on storage.objects for select to authenticated
  using (bucket_id = 'media' and (
    exists (select 1 from public.posts p where p.file = storage.objects.name)
    or exists (select 1 from public.stories st where st.file = storage.objects.name)
    or exists (select 1 from public.profiles pr where pr.avatar = storage.objects.name or pr.cover = storage.objects.name)));

drop policy if exists wasla_voice_insert on storage.objects;
create policy wasla_voice_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'voice' and split_part(name, '_', 1) = auth.uid()::text);
drop policy if exists wasla_voice_read on storage.objects;
create policy wasla_voice_read on storage.objects for select to authenticated
  using (bucket_id = 'voice' and exists (
    select 1 from public.messages m where m.file = storage.objects.name and (m.from_id = auth.uid() or m.to_id = auth.uid())));

-- ---------- cleanup of disappearing messages (optional, needs pg_cron) ----------
do $$
begin
  if exists (select 1 from pg_available_extensions where name = 'pg_cron') then
    create extension if not exists pg_cron;
    perform cron.unschedule(jobid) from cron.job where jobname = 'wasla_purge';
    perform cron.schedule('wasla_purge', '*/5 * * * *',
      $cron$ delete from public.messages where expires_at is not null and expires_at < (extract(epoch from now()) * 1000)::bigint; $cron$);
  end if;
exception when others then
  raise notice 'pg_cron not set up: %', sqlerrm;
end $$;
