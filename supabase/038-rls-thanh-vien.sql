-- WO-GP-01: bổ sung quyền Thành viên còn thiếu, giữ nguyên nguyên tắc
-- ẩn danh không đọc, Thành viên không ghi dữ liệu chính, Admin toàn quyền.
-- Chạy lại nhiều lần an toàn.

drop policy if exists pr_read on public.pending_requests;
create policy pr_read on public.pending_requests for select to authenticated
  using (public.current_role_name() in ('admin','member'));

drop policy if exists pe_insert on public.print_editions;
create policy pe_insert on public.print_editions for insert to authenticated
  with check (public.current_role_name() in ('admin','member'));

drop policy if exists exports_read on public.exports;
create policy exports_read on public.exports for select to authenticated
  using (public.current_role_name() in ('admin','member'));

drop policy if exists exports_insert on public.exports;
create policy exports_insert on public.exports for insert to authenticated
  with check (public.current_role_name() in ('admin','member'));

create or replace function public.get_public_settings()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare v_row public.app_settings%rowtype;
begin
  if public.current_role_name() not in ('admin','member') then
    raise exception 'Chua dang nhap';
  end if;
  select * into v_row from public.app_settings where id = 'default';
  if not found then
    return jsonb_build_object('id', 'default', 'ten_ho', '', 'cau_doi_trai', '', 'cau_doi_phai', '');
  end if;
  return jsonb_build_object(
    'id', v_row.id,
    'ten_ho', coalesce(v_row.ten_ho, ''),
    'cau_doi_trai', coalesce(v_row.cau_doi_trai, ''),
    'cau_doi_phai', coalesce(v_row.cau_doi_phai, '')
  );
end $$;
revoke execute on function public.get_public_settings() from anon, public;
grant execute on function public.get_public_settings() to authenticated;
