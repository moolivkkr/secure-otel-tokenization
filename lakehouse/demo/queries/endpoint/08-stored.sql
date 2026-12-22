-- user: tina
-- title: What is really stored in S3?
-- say: No function, no reveal: this is what somebody with a copy of the bucket gets.
SELECT event_time, user_name_tok, user_name_idx, src_endpoint_ip_tok, status
FROM endpoint.security.authentication
WHERE src_endpoint_ip_idx = {{index:ip:192.0.2.66}} AND status_id = 1;
