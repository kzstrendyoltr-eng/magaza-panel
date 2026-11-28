-- Yönetici (admin) rolü: pazaryeri bilgileri ve kullanıcı yönetimi yapabilir.
-- Sahip app_user tablosunda olmadığı için hiçbir kullanıcı/yönetici sahibi göremez, silemez, şifresini değiştiremez.
-- Yönetici kendi hesabını pasifleştiremez, silemez, sıfırlayamaz (kendini kilitlemesin diye).

create or replace function public._manager(p_token text, out uid bigint, out role text)
language plpgsql security definer set search_path = public as $$
begin
  select s.uid, s.role into uid, role from _session(p_token) s;
  if role not in ('owner', 'admin') then raise exception 'YETKI_YOK' using errcode = '42501'; end if;
end $$;

create or replace function public.app_users(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m record;
begin
  select * into m from _manager(p_token);
  return coalesce((select jsonb_agg(jsonb_build_object('id', u.id, 'username', u.username, 'display_name', u.display_name, 'role', u.role, 'active', u.active,
    'password_set', u.pass_hash is not null, 'invite_pending', u.invite_hash is not null and u.invite_expires > now(), 'invite_expires', u.invite_expires,
    'is_me', u.id = m.uid,
    'last_seen', (select max(last_used) from app_session s where s.user_id = u.id)) order by u.created_at) from app_user u), '[]'::jsonb);
end $$;

create or replace function public.app_user_save(p_token text, p_display text, p_username text, p_role text default 'user') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare uname text := _norm_user(p_username); code text := _invite_code(); uid bigint;
begin
  perform _manager(p_token);
  if uname !~ '^[a-z0-9._-]{3,30}$' then return jsonb_build_object('error', 'KULLANICI_ADI_GECERSIZ'); end if;
  if length(btrim(coalesce(p_display, ''))) < 2 then return jsonb_build_object('error', 'AD_GEREKLI'); end if;
  if exists (select 1 from app_user where username = uname) then return jsonb_build_object('error', 'KULLANICI_VAR'); end if;
  insert into app_user(username, display_name, role, invite_hash, invite_expires)
  values (uname, left(btrim(p_display), 60), case when p_role = 'admin' then 'admin' else 'user' end, extensions.crypt(code, extensions.gen_salt('bf', 8)), now() + interval '7 days')
  returning id into uid;
  return jsonb_build_object('id', uid, 'username', uname, 'invite_code', substr(code, 1, 4) || '-' || substr(code, 5, 4));
end $$;

create or replace function public.app_user_invite(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare code text := _invite_code(); m record;
begin
  select * into m from _manager(p_token);
  if p_id = m.uid then return jsonb_build_object('error', 'KENDINE_YAPAMAZ'); end if;
  update app_user set invite_hash = extensions.crypt(code, extensions.gen_salt('bf', 8)), invite_expires = now() + interval '7 days', pass_hash = null, active = true where id = p_id;
  if not found then return jsonb_build_object('error', 'BULUNAMADI'); end if;
  delete from app_session where user_id = p_id;
  return jsonb_build_object('invite_code', substr(code, 1, 4) || '-' || substr(code, 5, 4));
end $$;

create or replace function public.app_user_set(p_token text, p_id bigint, p_active boolean default null, p_role text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m record;
begin
  select * into m from _manager(p_token);
  if p_id = m.uid then return jsonb_build_object('error', 'KENDINE_YAPAMAZ'); end if;
  update app_user set active = coalesce(p_active, active), role = case when p_role in ('user', 'admin') then p_role else role end where id = p_id;
  if p_active is false then delete from app_session where user_id = p_id; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.app_user_delete(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m record;
begin
  select * into m from _manager(p_token);
  if p_id = m.uid then return jsonb_build_object('error', 'KENDINE_YAPAMAZ'); end if;
  delete from app_user where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

revoke all on function public._manager(text) from public, anon, authenticated;
grant execute on function public.app_users(text) to anon;
grant execute on function public.app_user_save(text, text, text, text) to anon;
grant execute on function public.app_user_invite(text, bigint) to anon;
grant execute on function public.app_user_set(text, bigint, boolean, text) to anon;
grant execute on function public.app_user_delete(text, bigint) to anon;

update public.app_user set role = 'admin' where username = 'mustafa';
