-- Avantis Security: lock down the Supabase tables and storage used by the website forms.
-- HOW TO USE: Supabase dashboard > SQL Editor > paste > Run. Read STEP 0 first.
-- Goal: the public website key can ONLY add new rows/files. It can never read, change or delete anything.
-- You (logged into the Supabase dashboard) are not affected and still see everything.

-- STEP 0 (optional, to see what exists today):
--   select tablename, policyname, cmd, roles from pg_policies where schemaname in ('public','storage');
--   select id, public from storage.buckets;

-- STEP 1: turn on row-level security
alter table public.quote_requests   enable row level security;
alter table public.job_applications enable row level security;

-- STEP 2: allow public INSERT only, with size limits (no select/update/delete policies = denied)
drop policy if exists "public can submit quotes" on public.quote_requests;
create policy "public can submit quotes" on public.quote_requests
  for insert to anon
  with check (
    char_length(name) between 1 and 100
    and char_length(email) between 3 and 150
    and char_length(message) between 1 and 2000
  );

drop policy if exists "public can submit applications" on public.job_applications;
create policy "public can submit applications" on public.job_applications
  for insert to anon
  with check (
    char_length(full_name) between 1 and 100
    and char_length(email) between 3 and 150
    and char_length(phone) between 5 and 30
    and char_length(bsp_number) between 1 and 30
  );

-- STEP 3: make the file bucket private, cap file size and types
update storage.buckets
   set public = false,
       file_size_limit = 10485760,  -- 10 MB
       allowed_mime_types = array[
         'image/jpeg','image/png','image/gif','image/webp','image/heic','image/heif',
         'application/pdf','application/msword',
         'application/vnd.openxmlformats-officedocument.wordprocessingml.document']
 where id = 'applications';

-- STEP 4: public may only upload into the two expected folders; no read/list/overwrite/delete
drop policy if exists "public can upload applications" on storage.objects;
create policy "public can upload applications" on storage.objects
  for insert to anon
  with check (
    bucket_id = 'applications'
    and (storage.foldername(name))[1] in ('bsp-cards','cv-resumes')
  );

-- IMPORTANT: if STEP 0 shows older policies that allow anon SELECT, UPDATE or DELETE on these
-- tables or on storage.objects, drop them (drop policy "<name>" on <table>;).
-- Also confirm the 'notify-application' edge function only sends the notification email and
-- does not trust or return data from the request.
