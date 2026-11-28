-- Çok kullanıcılı giriş
--  * Sahip: kullanıcı adı yok, adı hiçbir yerde saklanmaz. Giriş ekranında kullanıcı adı boş bırakılıp şifre yazılır.
--    Kullanıcı listesinde görünmez; diğer kullanıcılar sahibi göremez, silemez, şifresini değiştiremez.
--  * Kullanıcılar: kullanıcı adı + şifre. Sahip davet kodu üretir; kişi şifresini kendisi belirler (sahip bilmez).
--    Rol 'user': özet/ürünleri görür, maliyet girer; pazaryeri anahtarlarına ve kullanıcı yönetimine erişemez.

create table if not exists public.app_user (
  id bigserial primary key,
  username text not null unique,          -- küçük harf, giriş için
  display_name text not null,
  role text not null default 'user' check (role in ('user', 'admin')),
  pass_hash text,
  invite_hash text,
  invite_expires timestamptz,
  active boolean not null default true,
  created_at timestamptz default now()
);
alter table public.app_user enable row level security;
revoke all on public.app_user from anon, authenticated;
grant select, insert, update, delete on public.app_user to service_role;
grant usage, select on sequence public.app_user_id_seq to service_role;

alter table public.app_session add column if not exists user_id bigint references public.app_user(id) on delete cascade; -- null = sahip

create or replace function public._norm_user(p text) returns text language sql immutable as $$
  select lower(translate(btrim(coalesce(p, '')), 'İIıĞğÜüŞşÖöÇç', 'iiigguussoocc'))
$$;

-- oturum → (user_id, rol). Sahip: user_id null, rol 'owner'
create or replace function public._session(p_token text, out uid bigint, out role text)
language plpgsql security definer set search_path = public, extensions as $$
declare h text := encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex'); s app_session;
begin
  update app_session set last_used = now(), expires_at = greatest(expires_at, now() + interval '30 days')
   where token_hash = h and expires_at > now() returning * into s;
  if s.token_hash is null then raise exception 'OTURUM_GECERSIZ' using errcode = '28000'; end if;
  uid := s.user_id;
  if uid is null then role := 'owner';
  else
    select u.role into role from app_user u where u.id = uid and u.active;
    if role is null then delete from app_session where token_hash = h; raise exception 'OTURUM_GECERSIZ' using errcode = '28000'; end if;
  end if;
end $$;

create or replace function public._auth(p_token text) returns void
language plpgsql security definer set search_path = public as $$
begin perform _session(p_token); end $$;

create or replace function public._owner(p_token text) returns void
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from _session(p_token);
  if r.role <> 'owner' then raise exception 'YETKI_YOK' using errcode = '42501'; end if;
end $$;

create or replace function public._new_session(p_uid bigint, p_agent text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare tok text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into app_session(token_hash, expires_at, agent, user_id) values (encode(extensions.digest(tok, 'sha256'), 'hex'), now() + interval '30 days', left(p_agent, 200), p_uid);
  return tok;
end $$;

drop function if exists public.app_login(text, text);
create or replace function public.app_login(p_user text, p_pass text, p_agent text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_ip text := _client_ip(); s app_secret; u app_user; uname text := _norm_user(p_user);
begin
  if (select count(*) from app_login_fail f where f.ip = v_ip and f.at > now() - interval '15 minutes') >= 5
     or (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then
    return jsonb_build_object('error', 'COK_DENEME');
  end if;
  if uname = '' then
    select * into s from app_secret where id = 1;
    if s.pass_hash is not null and s.pass_hash = extensions.crypt(coalesce(p_pass, ''), s.pass_hash) then
      return jsonb_build_object('token', _new_session(null, p_agent));
    end if;
  else
    select * into u from app_user where username = uname and active;
    if u.pass_hash is not null and u.pass_hash = extensions.crypt(coalesce(p_pass, ''), u.pass_hash) then
      return jsonb_build_object('token', _new_session(u.id, p_agent));
    end if;
  end if;
  insert into app_login_fail(ip) values (v_ip);
  return jsonb_build_object('error', 'GIRIS_HATALI');
end $$;

-- davet koduyla ilk şifre
create or replace function public.app_accept_invite(p_user text, p_code text, p_new text, p_agent text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_ip text := _client_ip(); u app_user;
begin
  if (select count(*) from app_login_fail f where f.ip = v_ip and f.at > now() - interval '15 minutes') >= 5
     or (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then
    return jsonb_build_object('error', 'COK_DENEME');
  end if;
  select * into u from app_user where username = _norm_user(p_user) and active for update;
  if u.invite_hash is null or u.invite_expires < now() or u.invite_hash <> extensions.crypt(upper(btrim(coalesce(p_code, ''))), u.invite_hash) then
    insert into app_login_fail(ip) values (v_ip);
    return jsonb_build_object('error', 'DAVET_HATALI');
  end if;
  if length(coalesce(p_new, '')) < 8 then return jsonb_build_object('error', 'SIFRE_KISA'); end if;
  update app_user set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), invite_hash = null, invite_expires = null where id = u.id;
  delete from app_session where user_id = u.id;
  return jsonb_build_object('token', _new_session(u.id, p_agent));
end $$;

create or replace function public.app_me(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from _session(p_token);
  return jsonb_build_object('role', r.role, 'name', (select display_name from app_user where id = r.uid));
end $$;

create or replace function public.app_change_password(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; h text;
begin
  select * into r from _session(p_token);
  if (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then return jsonb_build_object('error', 'COK_DENEME'); end if;
  if r.uid is null then select pass_hash into h from app_secret where id = 1; else select pass_hash into h from app_user where id = r.uid; end if;
  if h is null or h <> extensions.crypt(coalesce(p_old, ''), h) then insert into app_login_fail(ip) values (_client_ip()); return jsonb_build_object('error', 'SIFRE_HATALI'); end if;
  if length(coalesce(p_new, '')) < 8 then return jsonb_build_object('error', 'SIFRE_KISA'); end if;
  if r.uid is null then
    update app_secret set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), updated_at = now() where id = 1;
    delete from app_session where user_id is null;
  else
    update app_user set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)) where id = r.uid;
    delete from app_session where user_id = r.uid;
  end if;
  return jsonb_build_object('token', _new_session(r.uid, 'sifre-degisti'));
end $$;

-- ── kullanıcı yönetimi (yalnızca sahip) ──
create or replace function public._invite_code() returns text language sql volatile as $$
  select string_agg(substr('ABCDEFGHJKMNPQRSTUVWXYZ23456789', 1 + (get_byte(b, i) % 31), 1), '' order by i)
  from (select extensions.gen_random_bytes(8) b) x, generate_series(0, 7) i
$$;

create or replace function public.app_users(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _owner(p_token);
  return coalesce((select jsonb_agg(jsonb_build_object('id', u.id, 'username', u.username, 'display_name', u.display_name, 'role', u.role, 'active', u.active,
    'password_set', u.pass_hash is not null, 'invite_pending', u.invite_hash is not null and u.invite_expires > now(), 'invite_expires', u.invite_expires,
    'last_seen', (select max(last_used) from app_session s where s.user_id = u.id)) order by u.created_at) from app_user u), '[]'::jsonb);
end $$;

create or replace function public.app_user_save(p_token text, p_display text, p_username text, p_role text default 'user') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare uname text := _norm_user(p_username); code text := _invite_code(); uid bigint;
begin
  perform _owner(p_token);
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
declare code text := _invite_code();
begin
  perform _owner(p_token);
  update app_user set invite_hash = extensions.crypt(code, extensions.gen_salt('bf', 8)), invite_expires = now() + interval '7 days', pass_hash = null, active = true where id = p_id;
  if not found then return jsonb_build_object('error', 'BULUNAMADI'); end if;
  delete from app_session where user_id = p_id;
  return jsonb_build_object('invite_code', substr(code, 1, 4) || '-' || substr(code, 5, 4));
end $$;

create or replace function public.app_user_set(p_token text, p_id bigint, p_active boolean default null, p_role text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _owner(p_token);
  update app_user set active = coalesce(p_active, active), role = case when p_role in ('user', 'admin') then p_role else role end where id = p_id;
  if p_active is false then delete from app_session where user_id = p_id; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.app_user_delete(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _owner(p_token);
  delete from app_user where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- pazaryeri anahtarları: yalnızca sahip (ve 'admin' rolü)
create or replace function public._keys_allowed(p_token text) returns void
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from _session(p_token);
  if r.role not in ('owner', 'admin') then raise exception 'YETKI_YOK' using errcode = '42501'; end if;
end $$;

create or replace function public.app_mp_save(p_token text, p_code text, p_name text, p_fields jsonb) returns jsonb
language plpgsql security definer set search_path = public, vault as $$
declare k text; v text; vname text; sid uuid;
begin
  perform _keys_allowed(p_token);
  if p_code !~ '^[a-z0-9_]{2,30}$' then raise exception 'gecersiz kod'; end if;
  insert into ty_marketplaces(code, name) values (p_code, left(p_name, 60)) on conflict (code) do update set name = excluded.name;
  for k, v in select key, value from jsonb_each_text(p_fields) loop
    if k !~ '^[a-z0-9_]{2,30}$' then raise exception 'gecersiz alan'; end if;
    v := btrim(v);
    continue when v is null or v = '' or length(v) > 4000;
    if p_code = 'trendyol' and k = 'seller_id' then
      insert into ty_settings(key, value) values ('seller_id', v) on conflict (key) do update set value = excluded.value;
    else
      vname := mp_vault_name(p_code, k);
      select id into sid from vault.secrets where name = vname;
      if sid is null then perform vault.create_secret(v, vname, p_name || ' ' || k); else perform vault.update_secret(sid, v); end if;
    end if;
    update ty_marketplaces set fields_set = (select array_agg(distinct x) from unnest(fields_set || array[k]) x) where code = p_code;
  end loop;
  update ty_marketplaces set updated_at = now(), status = case when p_code = 'trendyol' then 'needs_keys' else 'waiting_module' end where code = p_code;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.app_mp_delete(p_token text, p_code text) returns boolean
language plpgsql security definer set search_path = public, vault as $$
begin
  perform _keys_allowed(p_token);
  delete from vault.secrets where name like 'mp_' || p_code || '_%' or (p_code = 'trendyol' and name like 'trendyol_%');
  delete from ty_marketplaces where code = p_code;
  return true;
end $$;

create or replace function public.app_mp_test(p_token text, p_code text) returns bigint
language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint;
begin
  perform _keys_allowed(p_token);
  if p_code <> 'trendyol' then return null; end if;
  select net.http_post(
    url := 'https://hetxphlnfeetxglbscyq.supabase.co/functions/v1/trendyol-sync',
    headers := jsonb_build_object('content-type', 'application/json', 'x-sync-token', (select value from ty_settings where key = 'sync_token')),
    body := '{"days":1,"parts":["orders"]}'::jsonb, timeout_milliseconds := 60000) into rid;
  return rid;
end $$;

revoke all on all functions in schema public from public, anon, authenticated;
grant execute on function public.app_status() to anon;
grant execute on function public.app_setup(text, text) to anon;
grant execute on function public.app_login(text, text, text) to anon;
grant execute on function public.app_accept_invite(text, text, text, text) to anon;
grant execute on function public.app_logout(text) to anon;
grant execute on function public.app_me(text) to anon;
grant execute on function public.app_change_password(text, text, text) to anon;
grant execute on function public.app_dashboard(text, date, date) to anon;
grant execute on function public.app_set_costs(text, jsonb) to anon;
grant execute on function public.app_mp_save(text, text, text, jsonb) to anon;
grant execute on function public.app_mp_delete(text, text) to anon;
grant execute on function public.app_mp_test(text, text) to anon;
grant execute on function public.app_mp_test_result(text, text, bigint) to anon;
grant execute on function public.app_sync_now(text) to anon;
grant execute on function public.app_sync_running(text) to anon;
grant execute on function public.app_users(text) to anon;
grant execute on function public.app_user_save(text, text, text, text) to anon;
grant execute on function public.app_user_invite(text, bigint) to anon;
grant execute on function public.app_user_set(text, bigint, boolean, text) to anon;
grant execute on function public.app_user_delete(text, bigint) to anon;
grant execute on function public.ty_get_creds() to service_role;
