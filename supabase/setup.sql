-- Boba Cream · esquema de base de datos (Supabase / Postgres)

create table if not exists public.staff (
  email text primary key,
  created_at timestamptz not null default now()
);

create table if not exists public.insumos (
  id text primary key,
  nombre text not null,
  unidad text not null default 'u',
  grupo text not null,
  orden int not null default 0,
  stock numeric not null default 0,
  minimo numeric not null default 0,
  contado boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.carta (
  id text primary key,
  precio numeric check (precio is null or precio >= 0),
  agotado boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.config (
  clave text primary key,
  valor jsonb
);

create table if not exists public.ventas (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  no int not null,
  items jsonb not null,
  total numeric not null check (total >= 0),
  pago text not null check (pago in ('efectivo','qr')),
  recibido numeric,
  nombre text check (nombre is null or char_length(nombre) <= 80),
  estado text not null default 'prep' check (estado in ('prep','listo','ent')),
  anulada boolean not null default false,
  consumo jsonb not null default '{}'::jsonb,
  pedido_web uuid,
  creado_por uuid default auth.uid()
);
create index if not exists ventas_created_at_idx on public.ventas (created_at desc);

create table if not exists public.pedidos_web (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  nombre text not null check (char_length(nombre) between 1 and 60),
  nota text check (nota is null or char_length(nota) <= 200),
  items jsonb not null check (jsonb_typeof(items) = 'array' and jsonb_array_length(items) between 1 and 30),
  total numeric not null check (total between 0 and 5000),
  estado text not null default 'nuevo' check (estado in ('nuevo','atendido','descartado'))
);
create index if not exists pedidos_web_estado_idx on public.pedidos_web (estado, created_at);

-- ¿El usuario actual es personal del puesto?
create or replace function public.is_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.staff where email = lower(auth.jwt() ->> 'email'));
$$;

-- Al iniciar sesión: el primer usuario registrado queda como dueño.
create or replace function public.soy_staff() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return false; end if;
  if not exists (select 1 from public.staff) then
    insert into public.staff(email) values (lower(auth.jwt() ->> 'email'));
  end if;
  return public.is_staff();
end $$;

-- Registra una venta y descuenta insumos en una sola operación.
create or replace function public.registrar_venta(
  p_items jsonb, p_total numeric, p_pago text, p_recibido numeric,
  p_nombre text, p_consumo jsonb, p_pedido uuid default null
) returns public.ventas
language plpgsql security definer set search_path = public as $$
declare v public.ventas; n int; k text; q numeric;
begin
  if not public.is_staff() then raise exception 'Sin acceso'; end if;
  perform pg_advisory_xact_lock(hashtext('boba_cream_no'));
  select count(*) + 1 into n from public.ventas
   where (created_at at time zone 'America/La_Paz')::date = (now() at time zone 'America/La_Paz')::date;
  insert into public.ventas(no, items, total, pago, recibido, nombre, consumo, pedido_web)
  values (n, p_items, p_total, p_pago, p_recibido, nullif(trim(p_nombre), ''), coalesce(p_consumo, '{}'::jsonb), p_pedido)
  returning * into v;
  for k, q in select key, value::numeric from jsonb_each_text(coalesce(p_consumo, '{}'::jsonb)) loop
    update public.insumos set stock = round(stock - q, 2), updated_at = now() where id = k;
  end loop;
  if p_pedido is not null then
    update public.pedidos_web set estado = 'atendido' where id = p_pedido;
  end if;
  return v;
end $$;

-- Anula una venta y devuelve los insumos.
create or replace function public.anular_venta(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare c jsonb; k text; q numeric;
begin
  if not public.is_staff() then raise exception 'Sin acceso'; end if;
  update public.ventas set anulada = true where id = p_id and not anulada returning consumo into c;
  if c is null then return; end if;
  for k, q in select key, value::numeric from jsonb_each_text(c) loop
    update public.insumos set stock = round(stock + q, 2), updated_at = now() where id = k;
  end loop;
end $$;

-- Entrada de mercadería (suma) o conteo físico (fija el stock).
create or replace function public.ajustar_insumo(p_id text, p_valor numeric, p_fijar boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_staff() then raise exception 'Sin acceso'; end if;
  update public.insumos
     set stock = case when p_fijar then p_valor else stock + p_valor end,
         contado = true, updated_at = now()
   where id = p_id;
end $$;

revoke all on function public.soy_staff() from public, anon;
revoke all on function public.registrar_venta(jsonb, numeric, text, numeric, text, jsonb, uuid) from public, anon;
revoke all on function public.anular_venta(uuid) from public, anon;
revoke all on function public.ajustar_insumo(text, numeric, boolean) from public, anon;
grant execute on function public.soy_staff() to authenticated;
grant execute on function public.registrar_venta(jsonb, numeric, text, numeric, text, jsonb, uuid) to authenticated;
grant execute on function public.anular_venta(uuid) to authenticated;
grant execute on function public.ajustar_insumo(text, numeric, boolean) to authenticated;

-- Seguridad por filas
alter table public.staff enable row level security;
alter table public.insumos enable row level security;
alter table public.carta enable row level security;
alter table public.config enable row level security;
alter table public.ventas enable row level security;
alter table public.pedidos_web enable row level security;

create policy staff_all on public.staff for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy insumos_all on public.insumos for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy config_all on public.config for all to authenticated using (public.is_staff()) with check (public.is_staff());
create policy carta_read on public.carta for select to anon, authenticated using (true);
create policy carta_write on public.carta for insert to authenticated with check (public.is_staff());
create policy carta_update on public.carta for update to authenticated using (public.is_staff()) with check (public.is_staff());
create policy ventas_read on public.ventas for select to authenticated using (public.is_staff());
create policy ventas_update on public.ventas for update to authenticated using (public.is_staff()) with check (public.is_staff());
create policy web_insert on public.pedidos_web for insert to anon, authenticated with check (estado = 'nuevo');
create policy web_read on public.pedidos_web for select to authenticated using (public.is_staff());
create policy web_update on public.pedidos_web for update to authenticated using (public.is_staff()) with check (public.is_staff());


-- Permisos de la API (la cuenta no los da automáticamente)
grant usage on schema public to anon, authenticated;
grant select on public.carta to anon, authenticated;
grant insert, update on public.carta to authenticated;
grant insert on public.pedidos_web to anon, authenticated;
grant select, update on public.pedidos_web to authenticated;
grant select, insert, update, delete on public.staff, public.insumos, public.config to authenticated;
grant select, update on public.ventas to authenticated;
grant execute on function public.is_staff() to anon, authenticated;

-- Cambios en vivo entre celulares
alter publication supabase_realtime add table public.ventas, public.insumos, public.carta, public.pedidos_web;

insert into public.insumos(id,nombre,unidad,grupo,orden,stock,minimo,contado) values
('v12','Vasos 12 oz','u','Vasos',0,0,30,false),
('v16','Vasos 16 oz','u','Vasos',1,0,30,false),
('v21','Vasos 21 oz','u','Vasos',2,0,30,false),
('p:Tapioca','Perlas tapioca','porc.','Perlas (Bol Fruit)',3,0,10,false),
('p:Chicle','Perlas chicle','porc.','Perlas (Bol Fruit)',4,0,10,false),
('p:Maracuyá','Perlas maracuyá','porc.','Perlas (Bol Fruit)',5,0,10,false),
('p:Frutilla','Perlas frutilla','porc.','Perlas (Bol Fruit)',6,0,10,false),
('p:Manzana verde','Perlas manzana verde','porc.','Perlas (Bol Fruit)',7,0,10,false),
('p:Mora','Perlas mora','porc.','Perlas (Bol Fruit)',8,0,10,false),
('p:Red Bull','Perlas red bull','porc.','Perlas (Bol Fruit)',9,0,10,false),
('h:Frutilla','Helado frutilla','bolas','Helado',10,0,12,false),
('h:Chocolate','Helado chocolate','bolas','Helado',11,0,12,false),
('h:Vainilla','Helado vainilla','bolas','Helado',12,0,12,false),
('h:Oreo','Helado oreo','bolas','Helado',13,0,12,false),
('h:Moka','Helado moka','bolas','Helado',14,0,12,false),
('h:Coco','Helado coco','bolas','Helado',15,0,12,false),
('leche','Leche','L','Lácteos',16,0,3,false),
('crema','Crema de leche','porc.','Lácteos',17,0,8,false),
('pan_p','Pan de panini','u','Cocina',18,0,6,false),
('pan_s','Pan de sándwich','u','Cocina',19,0,6,false),
('jamon','Jamón','porc.','Cocina',20,0,10,false),
('queso','Queso','porc.','Cocina',21,0,10,false),
('waffle','Mezcla de wafle','porc.','Cocina',22,0,4,false),
('brownie','Brownies','u','Cocina',23,0,4,false),
('fresas','Fresas','porc.','Cocina',24,0,4,false)
on conflict (id) do nothing;
