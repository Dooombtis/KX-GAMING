-- =====================================================================
-- KX GAMING — REFORÇO DE SEGURANÇA DO BANCO (rode depois dos outros 2 scripts)
-- Supabase > SQL Editor > New query > cole tudo > Run
-- (deixe a página no original, sem tradução automática)
-- =====================================================================

-- 1) Limites nos pedidos (impede lixo e valores absurdos)
alter table public.orders drop constraint if exists orders_limites;
alter table public.orders add constraint orders_limites check (
  jsonb_array_length(items) between 1 and 30
  and total <= 100000
  and char_length(coalesce(user_email, '')) <= 200
  and char_length(coalesce(user_name, '')) <= 100
);

-- 2) Tira permissões que ninguém precisa (a segurança por linha continua valendo)
revoke insert, update, delete, truncate on public.products from anon;
revoke all on public.admins from anon;
revoke all on public.admin_logs from anon;
revoke insert, update, delete, truncate on public.admin_logs from authenticated;
revoke select, update, delete, truncate on public.orders from anon;
revoke update, delete, truncate on public.orders from authenticated;

-- 3) Limite de eventos por minuto (protege o banco de ser inundado de logs)
create or replace function public.log_event(p_action text, p_details jsonb default '{}')
returns void language plpgsql security definer set search_path = public as $$
declare
  who text := coalesce(auth.jwt()->>'email', 'visitante');
  cap int  := case when coalesce(auth.jwt()->>'email', '') = '' then 300 else 120 end;
begin
  if not (p_action = any (array[
    'visita','pagina_aberta','carrinho_adicionou','carrinho_removeu','checkout_iniciado',
    'vendedor_escolhido','pix_copiado','cartao_conferido','suporte_email_aberto',
    'login_falhou','cadastro_falhou','esqueci_senha_pedido','logout'
  ])) then
    raise exception 'acao invalida';
  end if;
  if length(coalesce(p_details, '{}')::text) > 2000 then
    raise exception 'detalhes grandes demais';
  end if;
  if (select count(*) from public.admin_logs
        where admin_email = who and created_at > now() - interval '1 minute') >= cap then
    return;
  end if;
  insert into public.admin_logs(admin_email, action, details)
  values (who, p_action, coalesce(p_details, '{}'));
end $$;
revoke all on function public.log_event(text, jsonb) from public;
grant execute on function public.log_event(text, jsonb) to anon, authenticated;
