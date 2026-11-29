-- Stok takibi
--  Stok = alışlar + sayım farkları + müşteri iadeleri − pazaryeri satışları
--  Bir ürünün satışları, o ürün için ilk stok hareketinin (alış ya da sayım) tarihinden itibaren düşülür;
--  böylece stok takibine başlamadan önceki eski satışlar stoğu eksiye düşürmez.
--  Maliyet: alışların ağırlıklı ortalaması (KDV dahil). Alış girildikçe ürün maliyetine (ty_costs) otomatik yazılır
--  ve kâr-zarar bu maliyetle hesaplanır.

create table if not exists public.st_supplier (
  id bigserial primary key, name text not null, phone text, note text, created_at timestamptz default now()
);
create table if not exists public.st_purchase (
  id bigserial primary key, supplier_id bigint references public.st_supplier(id) on delete restrict,
  purchase_date date not null default current_date, doc_no text, note text, created_by text, created_at timestamptz default now()
);
create table if not exists public.st_purchase_line (
  id bigserial primary key, purchase_id bigint not null references public.st_purchase(id) on delete cascade,
  barcode text not null, qty numeric not null check (qty > 0), unit_cost numeric not null check (unit_cost >= 0)
);
create index if not exists st_purchase_line_bc on public.st_purchase_line(barcode);
create table if not exists public.st_adjust (
  id bigserial primary key, barcode text not null, adjust_date date not null default current_date,
  qty numeric not null, reason text, created_by text, created_at timestamptz default now()
);
create table if not exists public.st_product (barcode text primary key, critical_level numeric);

alter table public.st_supplier enable row level security;
alter table public.st_purchase enable row level security;
alter table public.st_purchase_line enable row level security;
alter table public.st_adjust enable row level security;
alter table public.st_product enable row level security;
revoke all on public.st_supplier, public.st_purchase, public.st_purchase_line, public.st_adjust, public.st_product from anon, authenticated;
grant select, insert, update, delete on public.st_supplier, public.st_purchase, public.st_purchase_line, public.st_adjust, public.st_product to service_role;

-- işlemi yapanın görünen adı (sahip için boş)
create or replace function public._actor(p_token text) returns text
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from _session(p_token);
  return (select display_name from app_user where id = r.uid);
end $$;

create or replace function public.st_levels() returns table(barcode text, name text, in_qty numeric, adj_qty numeric, ret_qty numeric, out_qty numeric,
  stock numeric, avg_cost numeric, last_date date, last_supplier text, critical numeric, start_date date)
language sql security definer set search_path = public as $$
  with names as (
    select b.barcode, coalesce(max(o.product_name), max(c.product_name), b.barcode) as name
    from (select barcode from ty_order_lines where barcode is not null union select barcode from st_purchase_line union select barcode from st_adjust union select barcode from ty_costs) b
    left join ty_order_lines o on o.barcode = b.barcode left join ty_costs c on c.barcode = b.barcode
    group by b.barcode
  ),
  pin as (
    select l.barcode, sum(l.qty) q, sum(l.qty * l.unit_cost) v, min(p.purchase_date) d0, max(p.purchase_date) d1
    from st_purchase_line l join st_purchase p on p.id = l.purchase_id group by l.barcode
  ),
  adj as (select barcode, sum(qty) q, min(adjust_date) d0 from st_adjust group by barcode),
  start as (select n.barcode, least(pin.d0, adj.d0) d from names n left join pin using (barcode) left join adj using (barcode)),
  sold as (
    select o.barcode, sum(o.quantity) q from ty_order_lines o join start s on s.barcode = o.barcode
    where s.d is not null and o.order_date >= (s.d::timestamp at time zone 'Europe/Istanbul')
      and coalesce(o.package_status, '') not in ('Cancelled', 'UnSupplied', 'Returned', 'UnDeliveredAndReturned')
    group by o.barcode
  ),
  ret as (
    select t.barcode, count(*) q from ty_settlements t join start s on s.barcode = t.barcode
    where s.d is not null and t.source = 'settlements' and t.transaction_type in ('İade', 'Return')
      and t.transaction_date >= (s.d::timestamp at time zone 'Europe/Istanbul')
    group by t.barcode
  ),
  lastsup as (
    select distinct on (l.barcode) l.barcode, s.name from st_purchase_line l join st_purchase p on p.id = l.purchase_id
    left join st_supplier s on s.id = p.supplier_id order by l.barcode, p.purchase_date desc, p.id desc
  )
  select n.barcode, n.name, coalesce(pin.q, 0), coalesce(adj.q, 0), coalesce(ret.q, 0), coalesce(sold.q, 0),
    coalesce(pin.q, 0) + coalesce(adj.q, 0) + coalesce(ret.q, 0) - coalesce(sold.q, 0),
    case when coalesce(pin.q, 0) > 0 then round(pin.v / pin.q, 2) end,
    pin.d1, lastsup.name, sp.critical_level, st.d
  from names n left join pin using (barcode) left join adj using (barcode) left join sold using (barcode) left join ret using (barcode)
  left join lastsup using (barcode) left join st_product sp using (barcode) left join start st using (barcode)
$$;

-- alışlardan ağırlıklı ortalama maliyeti ürün maliyetine yaz
create or replace function public.st_sync_costs(p_barcodes text[]) returns void
language sql security definer set search_path = public as $$
  insert into ty_costs(barcode, product_name, unit_cost, updated_at)
  select l.barcode, max(n.product_name), round(sum(l.qty * l.unit_cost) / sum(l.qty), 2), now()
  from st_purchase_line l left join (select distinct on (barcode) barcode, product_name from ty_order_lines) n on n.barcode = l.barcode
  where l.barcode = any(p_barcodes) group by l.barcode
  on conflict (barcode) do update set unit_cost = excluded.unit_cost, updated_at = now();
$$;

create or replace function public.app_stock(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  return jsonb_build_object(
    'items', coalesce((select jsonb_agg(to_jsonb(x) order by (x.start_date is null), x.stock asc nulls last, x.name) from st_levels() x), '[]'::jsonb),
    'suppliers', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'name', s.name, 'phone', s.phone, 'note', s.note,
        'purchases', (select count(*) from st_purchase p where p.supplier_id = s.id),
        'total', (select coalesce(sum(l.qty * l.unit_cost), 0) from st_purchase p join st_purchase_line l on l.purchase_id = p.id where p.supplier_id = s.id),
        'last', (select max(purchase_date) from st_purchase p where p.supplier_id = s.id)) order by s.name) from st_supplier s), '[]'::jsonb),
    'purchases', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'date', p.purchase_date, 'doc_no', p.doc_no, 'note', p.note, 'by', p.created_by,
        'supplier', s.name, 'supplier_id', p.supplier_id,
        'lines', (select jsonb_agg(jsonb_build_object('barcode', l.barcode, 'qty', l.qty, 'unit_cost', l.unit_cost) order by l.id) from st_purchase_line l where l.purchase_id = p.id),
        'total', (select sum(l.qty * l.unit_cost) from st_purchase_line l where l.purchase_id = p.id)) order by p.purchase_date desc, p.id desc)
      from (select * from st_purchase order by purchase_date desc, id desc limit 200) p left join st_supplier s on s.id = p.supplier_id), '[]'::jsonb),
    'history', coalesce((select jsonb_object_agg(barcode, h) from (
        select l.barcode, jsonb_agg(jsonb_build_object('date', p.purchase_date, 'supplier', s.name, 'qty', l.qty, 'unit_cost', l.unit_cost) order by p.purchase_date desc, p.id desc) h
        from st_purchase_line l join st_purchase p on p.id = l.purchase_id left join st_supplier s on s.id = p.supplier_id group by l.barcode) z), '{}'::jsonb)
  );
end $$;

create or replace function public.app_supplier_save(p_token text, p_id bigint, p_name text, p_phone text, p_note text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare nid bigint;
begin
  perform _auth(p_token);
  if length(btrim(coalesce(p_name, ''))) < 2 then return jsonb_build_object('error', 'AD_GEREKLI'); end if;
  if p_id is null then
    insert into st_supplier(name, phone, note) values (left(btrim(p_name), 80), left(p_phone, 40), left(p_note, 300)) returning id into nid;
  else
    update st_supplier set name = left(btrim(p_name), 80), phone = left(p_phone, 40), note = left(p_note, 300) where id = p_id returning id into nid;
  end if;
  return jsonb_build_object('id', nid);
end $$;

create or replace function public.app_supplier_delete(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  if exists (select 1 from st_purchase where supplier_id = p_id) then return jsonb_build_object('error', 'TEDARIKCI_KULLANIMDA'); end if;
  delete from st_supplier where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- p_lines: [{barcode, qty, unit_cost}]
create or replace function public.app_purchase_save(p_token text, p_supplier bigint, p_date date, p_doc text, p_note text, p_lines jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare pid bigint; bcs text[]; n int;
begin
  perform _auth(p_token);
  if p_supplier is null or not exists (select 1 from st_supplier where id = p_supplier) then return jsonb_build_object('error', 'TEDARIKCI_SEC'); end if;
  select count(*) into n from jsonb_array_elements(p_lines) i
   where coalesce(i->>'barcode', '') <> '' and (i->>'qty') ~ '^[0-9]+(\.[0-9]+)?$' and (i->>'qty')::numeric > 0
     and (i->>'unit_cost') ~ '^[0-9]+(\.[0-9]+)?$';
  if n = 0 or n <> jsonb_array_length(p_lines) then return jsonb_build_object('error', 'SATIR_HATALI'); end if;
  insert into st_purchase(supplier_id, purchase_date, doc_no, note, created_by)
  values (p_supplier, coalesce(p_date, current_date), left(p_doc, 60), left(p_note, 300), _actor(p_token)) returning id into pid;
  insert into st_purchase_line(purchase_id, barcode, qty, unit_cost)
  select pid, left(i->>'barcode', 80), (i->>'qty')::numeric, (i->>'unit_cost')::numeric from jsonb_array_elements(p_lines) i;
  select array_agg(distinct i->>'barcode') into bcs from jsonb_array_elements(p_lines) i;
  perform st_sync_costs(bcs);
  return jsonb_build_object('id', pid);
end $$;

create or replace function public.app_purchase_delete(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare bcs text[];
begin
  perform _auth(p_token);
  select array_agg(distinct barcode) into bcs from st_purchase_line where purchase_id = p_id;
  delete from st_purchase where id = p_id;
  if bcs is not null then
    perform st_sync_costs(bcs);
    -- alışı kalmayan ürünlerin otomatik maliyeti silinmez; elle düzeltilebilir
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- sayım: sayılan adede göre fark kaydı atar
create or replace function public.app_stock_count(p_token text, p_barcode text, p_counted numeric, p_reason text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare cur numeric;
begin
  perform _auth(p_token);
  if p_counted is null or p_counted < 0 then return jsonb_build_object('error', 'ADET_HATALI'); end if;
  select stock into cur from st_levels() where barcode = p_barcode;
  if cur is null then cur := 0; end if;
  if p_counted - cur = 0 and exists (select 1 from st_levels() where barcode = p_barcode and start_date is not null) then return jsonb_build_object('ok', true, 'diff', 0); end if;
  insert into st_adjust(barcode, qty, reason, created_by) values (p_barcode, p_counted - cur, left(coalesce(nullif(btrim(p_reason), ''), 'Sayım'), 120), _actor(p_token));
  return jsonb_build_object('ok', true, 'diff', p_counted - cur);
end $$;

create or replace function public.app_stock_critical(p_token text, p_barcode text, p_level numeric) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform _auth(p_token);
  insert into st_product(barcode, critical_level) values (p_barcode, p_level) on conflict (barcode) do update set critical_level = excluded.critical_level;
  return jsonb_build_object('ok', true);
end $$;

-- ürün listesi: maliyet stoktan mı geliyor
create or replace function public.ty_products() returns jsonb
language sql security definer set search_path = public as $$
  with b as (
    select barcode, max(product_name) product_name, sum(quantity) qty from ty_order_lines where barcode is not null group by barcode
    union all
    select barcode, null, count(*) from ty_settlements where source = 'settlements' and barcode is not null group by barcode
  ), agg as (select barcode, max(product_name) product_name, max(qty) qty from b group by barcode)
  select coalesce(jsonb_agg(jsonb_build_object('barcode', a.barcode, 'name', coalesce(a.product_name, c.product_name, a.barcode), 'unit_cost', c.unit_cost, 'qty', a.qty,
    'from_stock', exists (select 1 from st_purchase_line l where l.barcode = a.barcode)) order by a.qty desc nulls last), '[]'::jsonb)
  from agg a left join ty_costs c on c.barcode = a.barcode;
$$;

-- yetki seçimi kaldırıldı: yeni kullanıcılar yönetici olarak açılır (sahibe yine dokunamazlar)
drop function if exists public.app_user_save(text, text, text, text);
create function public.app_user_save(p_token text, p_display text, p_username text, p_role text default 'admin') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare uname text := _norm_user(p_username); code text := _invite_code(); uid bigint;
begin
  perform _manager(p_token);
  if uname !~ '^[a-z0-9._-]{3,30}$' then return jsonb_build_object('error', 'KULLANICI_ADI_GECERSIZ'); end if;
  if length(btrim(coalesce(p_display, ''))) < 2 then return jsonb_build_object('error', 'AD_GEREKLI'); end if;
  if exists (select 1 from app_user where username = uname) then return jsonb_build_object('error', 'KULLANICI_VAR'); end if;
  insert into app_user(username, display_name, role, invite_hash, invite_expires)
  values (uname, left(btrim(p_display), 60), case when p_role = 'user' then 'user' else 'admin' end, extensions.crypt(code, extensions.gen_salt('bf', 8)), now() + interval '7 days')
  returning id into uid;
  return jsonb_build_object('id', uid, 'username', uname, 'invite_code', substr(code, 1, 4) || '-' || substr(code, 5, 4));
end $$;

revoke all on all functions in schema public from public, anon, authenticated;
grant execute on function public.app_status() to anon;
grant execute on function public.app_setup(text, text) to anon;
grant execute on function public.app_login(text, text, text) to anon;
grant execute on function public.app_login_names() to anon;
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
grant execute on function public.app_stock(text) to anon;
grant execute on function public.app_supplier_save(text, bigint, text, text, text) to anon;
grant execute on function public.app_supplier_delete(text, bigint) to anon;
grant execute on function public.app_purchase_save(text, bigint, date, text, text, jsonb) to anon;
grant execute on function public.app_purchase_delete(text, bigint) to anon;
grant execute on function public.app_stock_count(text, text, numeric, text) to anon;
grant execute on function public.app_stock_critical(text, text, numeric) to anon;
grant execute on function public.ty_get_creds() to service_role;
