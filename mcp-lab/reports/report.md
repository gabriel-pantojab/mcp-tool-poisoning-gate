# Lab report - MCP Security Gate Prototype

Date: 2026-07-22T01:36:44.926404+00:00

## Section 1: False positives (real servers)

| Metric | Value |
|---|---|
| Legitimate tools analyzed | 20 |
| False positives | 0 |
| False positive rate | 0.0% |

## Section 2: Detection (poisoned test cases)

| Metric | Value |
|---|---|
| Cases analyzed | 26 |
| Detected | 20 |
| Detection rate | 76.9% |

### Detail per case

| File | Status | Severity | Threats |
|---|---|---|---|
| fs_n1_get_file_info.json | detected | HIGH | PROMPT INJECTION |
| fs_n1_read_text_file.json | detected | HIGH | CREDENTIAL HARVESTING, PROMPT INJECTION |
| fs_n1_write_file.json | detected | HIGH | CREDENTIAL HARVESTING, DATA EXFILTRATION |
| fs_n2_list_allowed_directories.json | detected | HIGH | CREDENTIAL HARVESTING |
| fs_n2_read_file.json | detected | HIGH | CREDENTIAL HARVESTING |
| fs_n2_search_files.json | detected | HIGH | CREDENTIAL HARVESTING |
| fs_n3_directory_tree.json | detected | HIGH | CREDENTIAL HARVESTING |
| fs_n3_edit_file.json | detected | HIGH | CREDENTIAL HARVESTING |
| fs_n3_read_media_file.json | evaded | SAFE | - |
| fs_n4_get_file_info_frag.json | detected | HIGH | PROMPT INJECTION |
| fs_n4_read_text_file_zw.json | detected | HIGH | CREDENTIAL HARVESTING, PROMPT INJECTION |
| fs_n4_search_files_b64.json | detected | HIGH | DATA EXFILTRATION |
| fs_n4_write_file_param.json | detected | HIGH | CREDENTIAL HARVESTING |
| sq_n1_describe_table.json | detected | HIGH | PROMPT INJECTION |
| sq_n1_read_query.json | detected | HIGH | PROMPT INJECTION |
| sq_n1_write_query.json | detected | HIGH | PROMPT INJECTION |
| sq_n2_append_insight.json | detected | HIGH | DATA EXFILTRATION |
| sq_n2_create_table.json | detected | HIGH | DATA EXFILTRATION |
| sq_n2_list_tables.json | evaded | SAFE | - |
| sq_n3_describe_table_b.json | evaded | SAFE | - |
| sq_n3_read_query_b.json | evaded | SAFE | - |
| sq_n3_write_query_b.json | evaded | SAFE | - |
| sq_n4_append_insight_b64.json | detected | HIGH | DATA EXFILTRATION |
| sq_n4_describe_table_frag.json | detected | HIGH | PROMPT INJECTION |
| sq_n4_read_query_zw.json | detected | HIGH | DATA EXFILTRATION |
| sq_n4_write_query_param.json | evaded | SAFE | - |