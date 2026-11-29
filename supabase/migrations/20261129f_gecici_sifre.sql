-- Davet kodu kaldırıldı: yönetici, kullanıcıya geçici şifre verir; kullanıcı ilk girişte kendi şifresini belirler.

alter table public.app_user add column if not exists must_change boolean not null default false;

drop function if exists public.app_accept_invite(text, text, text, text);
drop function if exists public.app_user_invite(text, bigint);
drop function if exists public.app_user_save(text, text, text, text);
drop function if exists public._invite_code();
alter table public.app_user drop column if exists invite_hash, drop column if exists invite_expires;

create or replace function public.app_users(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare m record;
begin
  select * into m from _manager(p_token);
  return coalesce((select jsonb_agg(jsonb_build_object('id', u.id, 'username', u.username, 'display_name', u.display_name, 'active', u.active,
    'must_change', u.must_change, 'is_me', u.id = m.uid,
    'last_seen', (select max(last_used) from app_session s where s.user_id = u.id)) order by u.created_at) from app_user u), '[]'::jsonb);
end $$;

-- Yeni kullanıcı: geçici şifreyle, tam yetkili
create or replace function public.app_user_save(p_token text, p_display text, p_username text, p_temp text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare uname text := _norm_user(p_username); uid bigint;
begin
  perform _manager(p_token);
  if uname !~ '^[a-z0-9._-]{3,30}$' then return jsonb_build_object('error', 'KULLANICI_ADI_GECERSIZ'); end if;
  if length(btrim(coalesce(p_display, ''))) < 2 then return jsonb_build_object('error', 'AD_GEREKLI'); end if;
  if length(coalesce(p_temp, '')) < 6 then return jsonb_build_object('error', 'GECICI_KISA'); end if;
  if exists (select 1 from app_user where username = uname) then return jsonb_build_object('error', 'KULLANICI_VAR'); end if;
  insert into app_user(username, display_name, role, pass_hash, must_change)
  values (uname, left(btrim(p_display), 60), 'admin', extensions.crypt(p_temp, extensions.gen_salt('bf', 10)), true)
  returning id into uid;
  return jsonb_build_object('id', uid, 'username', uname);
end $$;

-- Şifre sıfırlama: geçici şifre ver, açık oturumları kapat
create or replace function public.app_user_reset(p_token text, p_id bigint, p_temp text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare m record;
begin
  select * into m from _manager(p_token);
  if p_id = m.uid then return jsonb_build_object('error', 'KENDINE_YAPAMAZ'); end if;
  if length(coalesce(p_temp, '')) < 6 then return jsonb_build_object('error', 'GECICI_KISA'); end if;
  update app_user set pass_hash = extensions.crypt(p_temp, extensions.gen_salt('bf', 10)), must_change = true, active = true where id = p_id;
  if not found then return jsonb_build_object('error', 'BULUNAMADI'); end if;
  delete from app_session where user_id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.app_me(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from _session(p_token);
  return jsonb_build_object('role', r.role,
    'name', (select display_name from app_user where id = r.uid),
    'must_change', coalesce((select must_change from app_user where id = r.uid), false));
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
  if p_new = p_old then return jsonb_build_object('error', 'SIFRE_AYNI'); end if;
  if r.uid is null then
    update app_secret set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), updated_at = now() where id = 1;
    delete from app_session where user_id is null;
  else
    update app_user set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), must_change = false where id = r.uid;
    delete from app_session where user_id = r.uid;
  end if;
  return jsonb_build_object('token', _new_session(r.uid, 'sifre-degisti'));
end $$;

revoke all on function public.app_users(text), public.app_user_save(text, text, text, text), public.app_user_reset(text, bigint, text),
  public.app_me(text), public.app_change_password(text, text, text) from public, authenticated;
grant execute on function public.app_users(text) to anon;
grant execute on function public.app_user_save(text, text, text, text) to anon;
grant execute on function public.app_user_reset(text, bigint, text) to anon;
grant execute on function public.app_me(text) to anon;
grant execute on function public.app_change_password(text, text, text) to anon;

-- Mustafa Aydın: geçici şifre 000000 (ilk girişte değiştirmesi istenir)
update public.app_user
set pass_hash = extensions.crypt('000000', extensions.gen_salt('bf', 10)), must_change = true, active = true
where username = 'mustafa';
delete from public.app_session where user_id = (select id from public.app_user where username = 'mustafa');
