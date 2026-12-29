create table users (
  id bigint generated always as identity primary key,
  email text not null unique,
  password_hash text not null,
  role text not null default 'guest'
);

create table drinks (
  id bigint generated always as identity primary key,
  name text not null,
  price numeric not null
);
alter table drinks enable row level security;
create policy "menu is public" on drinks for select using (true);

create table tabs (
  id bigint generated always as identity primary key,
  user_id bigint not null references users (id),
  drink_id bigint not null references drinks (id),
  quantity int not null,
  total numeric not null
);
