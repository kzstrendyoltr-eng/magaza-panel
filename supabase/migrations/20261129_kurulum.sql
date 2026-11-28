-- Mağaza Paneli — veritabanı kurulumu
-- Güvenlik ilkesi:
--   * Tüm tablolar RLS açık ve politikasız: Data API üzerinden doğrudan okunamaz/yazılamaz.
--   * Sayfa yalnızca app_* fonksiyonlarını çağırabilir; hepsi oturum anahtarı ister (app_status/app_setup/app_login hariç).
--   * Pazaryeri API anahtarları Supabase Vault'ta şifreli durur; hiçbir app_* fonksiyonu geri döndürmez.
--   * Bu dosyada gizli bilgi yoktur. Senkron anahtarı kurulumda veritabanında rastgele üretilir.

create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron;

-- Postgres yeni fonksiyonlara varsayılan olarak PUBLIC çalıştırma izni verir; kapatıyoruz.
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;

-- ───────────── veri tabloları ─────────────
create table if not exists public.ty_settlements (
  id text primary key, source text not null, transaction_type text, transaction_date timestamptz,
  barcode text, description text, debt numeric default 0, credit numeric default 0,
  commission_rate numeric, commission_amount numeric, seller_revenue numeric,
  order_number text, shipment_package_id bigint, order_date timestamptz, payment_date timestamptz,
  raw jsonb, synced_at timestamptz default now()
);
create index if not exists ty_settlements_date_idx on public.ty_settlements (transaction_date);

create table if not exists public.ty_order_lines (
  shipment_package_id bigint not null, line_id bigint not null, order_number text, order_date timestamptz,
  package_status text, line_status text, barcode text, stock_code text, product_name text, quantity int,
  line_gross numeric, line_total_discount numeric, line_seller_discount numeric, line_ty_discount numeric,
  line_unit_price numeric, commission_rate numeric, vat_rate numeric, cargo_provider text, deci numeric,
  last_modified timestamptz, raw jsonb, synced_at timestamptz default now(),
  primary key (shipment_package_id, line_id)
);
create index if not exists ty_order_lines_date_idx on public.ty_order_lines (order_date);
create index if not exists ty_order_lines_barcode_idx on public.ty_order_lines (barcode);

create table if not exists public.ty_costs (barcode text primary key, product_name text, unit_cost numeric not null default 0, updated_at timestamptz default now());
create table if not exists public.ty_settings (key text primary key, value text);
create table if not exists public.ty_sync_log (id bigserial primary key, started_at timestamptz default now(), finished_at timestamptz, range_from timestamptz, range_to timestamptz, ok boolean, detail jsonb);
create table if not exists public.ty_marketplaces (
  code text primary key, name text not null, status text not null default 'needs_keys', fields_set text[] not null default '{}',
  created_at timestamptz default now(), updated_at timestamptz default now(), last_test_at timestamptz, last_test_ok boolean, last_error text
);

-- ───────────── giriş ─────────────
create table if not exists public.app_secret (id int primary key default 1 check (id = 1), pass_hash text, setup_hash text, updated_at timestamptz default now());
create table if not exists public.app_session (token_hash text primary key, created_at timestamptz default now(), last_used timestamptz default now(), expires_at timestamptz not null, agent text);
create table if not exists public.app_login_fail (id bigserial primary key, at timestamptz default now(), ip text);

alter table public.ty_settlements enable row level security;
alter table public.ty_order_lines enable row level security;
alter table public.ty_costs enable row level security;
alter table public.ty_settings enable row level security;
alter table public.ty_sync_log enable row level security;
alter table public.ty_marketplaces enable row level security;
alter table public.app_secret enable row level security;
alter table public.app_session enable row level security;
alter table public.app_login_fail enable row level security;
revoke all on all tables in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

insert into public.ty_settings(key, value) values ('sync_token', encode(extensions.gen_random_bytes(24), 'hex')) on conflict (key) do nothing;
insert into public.app_secret(id) values (1) on conflict (id) do nothing;

create or replace function public._client_ip() returns text language sql stable as $$
  select coalesce(split_part(nullif(current_setting('request.headers', true), '')::json->>'x-forwarded-for', ',', 1), 'yok')
$$;

-- oturum kontrolü: geçersizse hata, geçerliyse süreyi uzatır
create or replace function public._auth(p_token text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare h text := encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
begin
  update app_session set last_used = now(), expires_at = greatest(expires_at, now() + interval '30 days')
   where token_hash = h and expires_at > now();
  if not found then raise exception 'OTURUM_GECERSIZ' using errcode = '28000'; end if;
end $$;

create or replace function public.app_status() returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object('password_set', pass_hash is not null, 'setup_pending', setup_hash is not null) from app_secret where id = 1
$$;

-- ilk kurulum: tek kullanımlık kurulum kodu ile şifre belirlenir
create or replace function public.app_setup(p_code text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare s app_secret; tok text;
begin
  select * into s from app_secret where id = 1 for update;
  if s.pass_hash is not null then return jsonb_build_object('error', 'ZATEN_KURULU'); end if;
  if (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then return jsonb_build_object('error', 'COK_DENEME'); end if;
  -- hatalı denemede hata fırlatmıyoruz: fırlatsaydık deneme kaydı da geri alınırdı ve sınır işlemezdi
  if s.setup_hash is null or s.setup_hash <> extensions.crypt(coalesce(p_code, ''), s.setup_hash) then
    insert into app_login_fail(ip) values (_client_ip()); return jsonb_build_object('error', 'KOD_HATALI');
  end if;
  if length(coalesce(p_new, '')) < 8 then return jsonb_build_object('error', 'SIFRE_KISA'); end if;
  update app_secret set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), setup_hash = null, updated_at = now() where id = 1;
  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into app_session(token_hash, expires_at, agent) values (encode(extensions.digest(tok, 'sha256'), 'hex'), now() + interval '30 days', 'kurulum');
  return jsonb_build_object('token', tok);
end $$;

-- giriş: aynı IP'den 15 dakikada 5, toplamda 20 hatalı denemeden sonra geçici kilit
create or replace function public.app_login(p_pass text, p_agent text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare s app_secret; v_ip text := _client_ip(); tok text;
begin
  if (select count(*) from app_login_fail f where f.ip = v_ip and f.at > now() - interval '15 minutes') >= 5
     or (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then
    return jsonb_build_object('error', 'COK_DENEME');
  end if;
  select * into s from app_secret where id = 1;
  if s.pass_hash is null or s.pass_hash <> extensions.crypt(coalesce(p_pass, ''), s.pass_hash) then
    insert into app_login_fail(ip) values (v_ip);
    return jsonb_build_object('error', 'SIFRE_HATALI');
  end if;
  delete from app_login_fail where at < now() - interval '1 day';
  delete from app_session where expires_at < now();
  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into app_session(token_hash, expires_at, agent) values (encode(extensions.digest(tok, 'sha256'), 'hex'), now() + interval '30 days', left(p_agent, 200));
  return jsonb_build_object('token', tok);
end $$;

create or replace function public.app_logout(p_token text) returns boolean
language sql security definer set search_path = public, extensions as $$
  delete from app_session where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex') returning true
$$;

-- şifre değiştir: tüm diğer cihazların oturumu kapanır
create or replace function public.app_change_password(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare s app_secret; tok text;
begin
  perform _auth(p_token);
  select * into s from app_secret where id = 1;
  if (select count(*) from app_login_fail where at > now() - interval '15 minutes') >= 20 then return jsonb_build_object('error', 'COK_DENEME'); end if;
  if s.pass_hash <> extensions.crypt(coalesce(p_old, ''), s.pass_hash) then insert into app_login_fail(ip) values (_client_ip()); return jsonb_build_object('error', 'SIFRE_HATALI'); end if;
  if length(coalesce(p_new, '')) < 8 then return jsonb_build_object('error', 'SIFRE_KISA'); end if;
  update app_secret set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)), updated_at = now() where id = 1;
  delete from app_session;
  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into app_session(token_hash, expires_at, agent) values (encode(extensions.digest(tok, 'sha256'), 'hex'), now() + interval '30 days', 'sifre-degisti');
  return jsonb_build_object('token', tok);
end $$;

-- ───────────── iç fonksiyonlar (sayfa çağıramaz) ─────────────
create or replace function public.ty_get_creds() returns table(api_key text, api_secret text)
language sql security definer set search_path = public, vault as $$
  select (select decrypted_secret from vault.decrypted_secrets where name = 'trendyol_api_key'),
         (select decrypted_secret from vault.decrypted_secrets where name = 'trendyol_api_secret');
$$;

create or replace function public.ty_sync(p_days int default 35, p_from_ms bigint default null, p_to_ms bigint default null) returns bigint
language sql security definer set search_path = public, extensions as $$
  select net.http_post(
    url := 'https://hetxphlnfeetxglbscyq.supabase.co/functions/v1/trendyol-sync',
    headers := jsonb_build_object('content-type', 'application/json', 'x-sync-token', (select value from public.ty_settings where key = 'sync_token')),
    body := case when p_from_ms is not null then jsonb_build_object('from', p_from_ms, 'to', p_to_ms) else jsonb_build_object('days', p_days) end,
    timeout_milliseconds := 300000);
$$;

create or replace function public.ty_backfill(p_months int default 12) returns int
language plpgsql security definer set search_path = public as $$
begin
  insert into ty_settings(key, value) values
    ('backfill_cursor', ((extract(epoch from now()) * 1000)::bigint)::text),
    ('backfill_stop', ((extract(epoch from now() - make_interval(months => p_months)) * 1000)::bigint)::text)
  on conflict (key) do update set value = excluded.value;
  return p_months;
end $$;

create or replace function public.ty_backfill_step() returns text
language plpgsql security definer set search_path = public as $$
declare cur bigint; stop bigint; f bigint;
begin
  select value::bigint into cur from ty_settings where key = 'backfill_cursor';
  select value::bigint into stop from ty_settings where key = 'backfill_stop';
  if cur is null or stop is null or cur <= stop then return 'idle'; end if;
  if exists (select 1 from ty_sync_log where finished_at is null and started_at > now() - interval '5 minutes') then return 'busy'; end if;
  f := greatest(stop, cur - 30::bigint * 86400000);
  perform ty_sync(null, f, cur);
  update ty_settings set value = f::text where key = 'backfill_cursor';
  return 'started';
end $$;

create or replace function public.ty_class(src text, t text) returns text
language sql immutable as $$
  select case
    when src = 'settlements' and t in ('Satış', 'Sale') then 'sale'
    when src = 'settlements' and t in ('İade', 'Return') then 'return'
    when src = 'settlements' then 'discount'
    when t ilike '%kargo%' then 'cargo'
    when t ilike '%platform hizmet%' then 'service_fee'
    when t ilike '%reklam%' then 'ads'
    when t ilike '%stopaj%' then 'tax'
    when t in ('Ödeme', 'Komisyon Faturası', 'Tahsilat Fişi') or t ilike '%virman%' or t ilike '%transfer%' or t ilike '%havale%' or t ilike '%hakediş%' then 'excluded'
    else 'other'
  end
$$;

create or replace function public.ty_report(p_from date, p_to date) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  t_from timestamptz := (p_from::timestamp at time zone 'Europe/Istanbul');
  t_to   timestamptz := ((p_to + 1)::timestamp at time zone 'Europe/Istanbul');
  res jsonb;
begin
  with s as (
    select *, to_char(transaction_date at time zone 'Europe/Istanbul', 'YYYY-MM') as m,
      ty_class(source, transaction_type) as cls, case when credit > 0 then 1 else -1 end as sgn
    from ty_settlements where transaction_date >= t_from and transaction_date < t_to
  ),
  fin as (
    select m,
      sum(case when cls = 'sale' then credit else 0 end) gross,
      sum(case when cls = 'return' then debt - credit else 0 end) returns,
      sum(case when cls = 'discount' then debt - credit else 0 end) discounts,
      sum(case when source = 'settlements' then sgn * abs(coalesce(commission_amount, 0)) else 0 end) commission,
      sum(case when cls = 'cargo' then debt - credit else 0 end) cargo,
      sum(case when cls = 'service_fee' then debt - credit else 0 end) service_fee,
      sum(case when cls = 'ads' then debt - credit else 0 end) ads,
      sum(case when cls = 'other' then debt - credit else 0 end) other_ded,
      sum(case when cls = 'tax' then debt - credit else 0 end) stopaj,
      count(*) filter (where cls = 'sale') units_sold,
      count(*) filter (where cls = 'return') units_returned
    from s group by m
  ),
  cogs as (
    select s.m, sum(case when s.cls = 'sale' then coalesce(c.unit_cost, 0) when s.cls = 'return' then -coalesce(c.unit_cost, 0) else 0 end) cogs
    from s left join ty_costs c on c.barcode = s.barcode where s.cls in ('sale', 'return') group by s.m
  ),
  mrow as (
    select f.m as month, f.gross, f.returns, f.discounts, f.commission, f.cargo, f.service_fee, f.ads, f.other_ded, f.stopaj,
      coalesce(cg.cogs, 0) cogs, f.units_sold, f.units_returned,
      (f.gross - f.returns - f.discounts) net_sales,
      (f.gross - f.returns - f.discounts - f.commission - f.cargo - f.service_fee - f.ads - f.other_ded - coalesce(cg.cogs, 0)) net_profit
    from fin f left join cogs cg on cg.m = f.m
  ),
  names as (select distinct on (barcode) barcode, product_name from ty_order_lines where barcode is not null order by barcode, order_date desc),
  prod as (
    select s.barcode, coalesce(n.product_name, c.product_name, s.barcode) as name,
      count(*) filter (where s.cls = 'sale') sold, count(*) filter (where s.cls = 'return') returned,
      sum(case when s.cls = 'sale' then s.credit when s.cls in ('return', 'discount') then -(s.debt - s.credit) else 0 end) revenue,
      sum(s.sgn * abs(coalesce(s.commission_amount, 0))) commission, c.unit_cost
    from s left join names n on n.barcode = s.barcode left join ty_costs c on c.barcode = s.barcode
    where s.source = 'settlements' and s.barcode is not null
    group by s.barcode, n.product_name, c.product_name, c.unit_cost
  ),
  pending as (
    select count(distinct shipment_package_id) packages, coalesce(sum(coalesce(line_gross, 0) - coalesce(line_total_discount, 0)), 0) amount
    from ty_order_lines where order_date >= now() - interval '45 days'
      and coalesce(package_status, '') in ('Created', 'Picking', 'Invoiced', 'Shipped', 'AtCollectionPoint', 'Awaiting', 'Verified')
  )
  select jsonb_build_object(
    'months', coalesce((select jsonb_agg(to_jsonb(x) order by x.month) from mrow x), '[]'::jsonb),
    'products', coalesce((select jsonb_agg(jsonb_build_object('barcode', p.barcode, 'name', p.name, 'sold', p.sold, 'returned', p.returned,
        'revenue', p.revenue, 'commission', p.commission, 'unit_cost', p.unit_cost,
        'profit', p.revenue - p.commission - (p.sold - p.returned) * coalesce(p.unit_cost, 0)) order by p.revenue desc) from prod p), '[]'::jsonb),
    'pending', (select to_jsonb(pd) from pending pd),
    'last_sync', (select to_jsonb(l) from (select started_at, finished_at, ok, case when ok then null else left(detail::text, 300) end as err from ty_sync_log order by id desc limit 1) l),
    'first_data', (select min(transaction_date) from ty_settlements)
  ) into res;
  return res;
end $$;

create or replace function public.ty_products() returns jsonb
language sql security definer set search_path = public as $$
  with b as (
    select barcode, max(product_name) product_name, sum(quantity) qty from ty_order_lines where barcode is not null group by barcode
    union all
    select barcode, null, count(*) from ty_settlements where source = 'settlements' and barcode is not null group by barcode
  ), agg as (select barcode, max(product_name) product_name, max(qty) qty from b group by barcode)
  select coalesce(jsonb_agg(jsonb_build_object('barcode', a.barcode, 'name', coalesce(a.product_name, c.product_name, a.barcode), 'unit_cost', c.unit_cost, 'qty', a.qty) order by a.qty desc nulls last), '[]'::jsonb)
  from agg a left join ty_costs c on c.barcode = a.barcode;
$$;

create or replace function public.mp_vault_name(p_code text, p_field text) returns text
language sql immutable as $$
  select case when p_code = 'trendyol' and p_field in ('api_key', 'api_secret') then 'trendyol_' || p_field else 'mp_' || p_code || '_' || p_field end
$$;

-- ───────────── sayfanın çağırdığı fonksiyonlar (hepsi oturum ister) ─────────────
create or replace function public.app_dashboard(p_token text, p_from date, p_to date) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  return jsonb_build_object('report', ty_report(p_from, p_to), 'products', ty_products(),
    'markets', coalesce((select jsonb_agg(jsonb_build_object('code', code, 'name', name, 'status', status, 'fields_set', fields_set,
        'last_test_at', last_test_at, 'last_test_ok', last_test_ok, 'last_error', last_error) order by created_at) from ty_marketplaces), '[]'::jsonb));
end $$;

create or replace function public.app_set_costs(p_token text, p_items jsonb) returns int
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  perform _auth(p_token);
  insert into ty_costs(barcode, product_name, unit_cost, updated_at)
  select left(i->>'barcode', 80), left(i->>'name', 300), (i->>'unit_cost')::numeric, now()
  from jsonb_array_elements(p_items) i
  where coalesce(i->>'barcode', '') <> '' and (i->>'unit_cost') ~ '^[0-9]+(\.[0-9]+)?$' and (i->>'unit_cost')::numeric between 0 and 1000000
  on conflict (barcode) do update set unit_cost = excluded.unit_cost, product_name = excluded.product_name, updated_at = now();
  get diagnostics n = row_count;
  return n;
end $$;

create or replace function public.app_mp_save(p_token text, p_code text, p_name text, p_fields jsonb) returns jsonb
language plpgsql security definer set search_path = public, vault as $$
declare k text; v text; vname text; sid uuid;
begin
  perform _auth(p_token);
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
  perform _auth(p_token);
  delete from vault.secrets where name like 'mp_' || p_code || '_%' or (p_code = 'trendyol' and name like 'trendyol_%');
  delete from ty_marketplaces where code = p_code;
  return true;
end $$;

create or replace function public.app_mp_test(p_token text, p_code text) returns bigint
language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint;
begin
  perform _auth(p_token);
  if p_code <> 'trendyol' then return null; end if;
  select net.http_post(
    url := 'https://hetxphlnfeetxglbscyq.supabase.co/functions/v1/trendyol-sync',
    headers := jsonb_build_object('content-type', 'application/json', 'x-sync-token', (select value from ty_settings where key = 'sync_token')),
    body := '{"days":1,"parts":["orders"]}'::jsonb, timeout_milliseconds := 60000) into rid;
  return rid;
end $$;

create or replace function public.app_mp_test_result(p_token text, p_code text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public, net as $$
declare r record; ok boolean; msg text;
begin
  perform _auth(p_token);
  select status_code, content into r from net._http_response where id = p_id;
  if not found then return jsonb_build_object('done', false); end if;
  ok := coalesce((r.content::jsonb->>'ok')::boolean, false);
  msg := case when ok then null
              when r.content ilike '%401%' then 'Trendyol bilgileri kabul etmedi (401). Bilgileri kopyala düğmesiyle tekrar yapıştırın.'
              when r.content ilike '%tanımlı değil%' then 'Satıcı ID, API Key ve API Secret üçü de girilmeli.'
              else 'Bağlantı başarısız. Biraz sonra tekrar deneyin.' end;
  update ty_marketplaces set last_test_at = now(), last_test_ok = ok, last_error = msg, status = case when ok then 'active' else 'error' end where code = p_code;
  if ok and not exists (select 1 from ty_settlements) then perform ty_backfill(12); end if;
  return jsonb_build_object('done', true, 'ok', ok, 'error', msg);
end $$;

create or replace function public.app_sync_now(p_token text) returns bigint
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  if exists (select 1 from ty_sync_log where finished_at is null and started_at > now() - interval '5 minutes') then return 0; end if;
  return ty_sync(35);
end $$;

create or replace function public.app_sync_running(p_token text) returns boolean
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  return exists (select 1 from ty_sync_log where finished_at is null and started_at > now() - interval '6 minutes')
      or exists (select 1 from ty_settings c join ty_settings s on s.key = 'backfill_stop' where c.key = 'backfill_cursor' and c.value::bigint > s.value::bigint);
end $$;

-- ───────────── izinler ─────────────
revoke all on all functions in schema public from public, anon, authenticated;
grant execute on function public.app_status() to anon;
grant execute on function public.app_setup(text, text) to anon;
grant execute on function public.app_login(text, text) to anon;
grant execute on function public.app_logout(text) to anon;
grant execute on function public.app_change_password(text, text, text) to anon;
grant execute on function public.app_dashboard(text, date, date) to anon;
grant execute on function public.app_set_costs(text, jsonb) to anon;
grant execute on function public.app_mp_save(text, text, text, jsonb) to anon;
grant execute on function public.app_mp_delete(text, text) to anon;
grant execute on function public.app_mp_test(text, text) to anon;
grant execute on function public.app_mp_test_result(text, text, bigint) to anon;
grant execute on function public.app_sync_now(text) to anon;
grant execute on function public.app_sync_running(text) to anon;
grant execute on function public.ty_get_creds() to service_role;

-- ───────────── zamanlama ─────────────
select cron.schedule('trendyol-saatlik', '7 * * * *', $$select public.ty_sync(3)$$);
select cron.schedule('trendyol-gunluk', '17 1,10 * * *', $$select public.ty_sync(35)$$);
select cron.schedule('trendyol-gecmis', '* * * * *', $$select public.ty_backfill_step()$$);
select cron.schedule('temizlik', '43 3 * * *', $$delete from public.app_login_fail where at < now() - interval '1 day'; delete from public.app_session where expires_at < now(); delete from net._http_response where created < now() - interval '2 days'$$);
