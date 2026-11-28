-- Giriş ekranındaki açılır liste: yalnızca kullanıcıların görünen adları (sahip listede yok)
create or replace function public.app_login_names() returns jsonb
language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('u', username, 'n', display_name) order by display_name), '[]'::jsonb)
  from app_user where active
$$;

-- Seçili kullanıcının şifresi tutmazsa sahip şifresi denenir: sahip hangi ad seçili olursa olsun girebilir
create or replace function public.app_login(p_user text, p_pass text, p_agent text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_ip text := _client_ip(); s app_secret; u app_user; uname text := _norm_user(p_user);
begin
  if (select count(*) from app_login_fail f where f.ip = v_ip and f.at > now() - interval '15 minutes') >= 5
     or (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then
    return jsonb_build_object('error', 'COK_DENEME');
  end if;
  if uname <> '' then
    select * into u from app_user where username = uname and active;
    if u.pass_hash is not null and u.pass_hash = extensions.crypt(coalesce(p_pass, ''), u.pass_hash) then
      return jsonb_build_object('token', _new_session(u.id, p_agent));
    end if;
  end if;
  select * into s from app_secret where id = 1;
  if s.pass_hash is not null and s.pass_hash = extensions.crypt(coalesce(p_pass, ''), s.pass_hash) then
    return jsonb_build_object('token', _new_session(null, p_agent));
  end if;
  insert into app_login_fail(ip) values (v_ip);
  return jsonb_build_object('error', 'GIRIS_HATALI');
end $$;

revoke all on function public.app_login_names() from public, authenticated;
grant execute on function public.app_login_names() to anon;
revoke all on function public.app_login(text, text, text) from public, authenticated;
grant execute on function public.app_login(text, text, text) to anon;
