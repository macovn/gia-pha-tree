import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const schema = readFileSync(join(root, 'supabase/schema.sql'), 'utf8');
const migration = readFileSync(join(root, 'supabase/038-rls-thanh-vien.sql'), 'utf8');
const security = schema.slice(schema.indexOf('BẢO MẬT MẶC ĐỊNH (lệnh 004)'));

let failed = 0;
function check(label, ok) {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}`);
  if (!ok) failed += 1;
}

check('anon bị thu quyền bảng', security.includes('revoke all on all tables in schema public from anon'));
check('members chỉ Admin ghi', /create policy members_admin_write[\s\S]*current_role_name\(\) = 'admin'/.test(security));
check('Thành viên đọc members', security.includes('create policy members_read'));
check('Thành viên đọc đề xuất', security.includes('create policy pr_read'));
check('Thành viên gửi đề xuất', security.includes('create policy pr_insert'));
check('Thành viên ghi lịch sử ấn bản in', security.includes('create policy pe_insert'));
check('Thành viên ghi lịch sử xuất file', security.includes('create policy exports_insert'));
check('Thành viên đọc lịch sử xuất file', security.includes('create policy exports_read'));
check('app_settings trực tiếp chỉ Admin', /create policy settings_admin[\s\S]*current_role_name\(\) = 'admin'/.test(security));
check('RPC cài đặt công khai không trả email nhắc giỗ', security.includes('get_public_settings') && !security.slice(security.indexOf('get_public_settings')).includes('reminder_email'));
check('Storage đọc chỉ tài khoản đã đăng nhập', security.includes('create policy "gia-pha-media read"') && security.includes("for select to authenticated"));
check('Storage không còn policy đọc public ở phần bảo mật cuối', !security.includes('for select to public'));
check('Migration 038 có đủ policy bổ sung', ['pr_read', 'pe_insert', 'exports_read', 'exports_insert', 'get_public_settings'].every((x) => migration.includes(x)));

if (failed > 0) {
  console.error(`${failed} kiểm tra RLS lỗi.`);
  process.exit(1);
}
console.log('Tất cả kiểm tra RLS tĩnh đạt.');
