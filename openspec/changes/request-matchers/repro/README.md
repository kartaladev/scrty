# Reproduction: empty-segment deny-list bypass (D13)

`empty_segment_bypass_test.go.txt` is the reproducing test for D13, kept as text so it does not compile into the tree. It becomes the gin rows of task 5.2.

**Run against the tree as it is now:**

```sh
cp openspec/changes/request-matchers/repro/empty_segment_bypass_test.go.txt httpsec/ginsec/zz_repro_test.go
(cd httpsec/ginsec && go test -run TestAudit_GinRemoveExtraSlashDenyListBypass -count=1 -v ./...)
rm httpsec/ginsec/zz_repro_test.go
```

**Observed on `main` (2026-12-02)**, with gin `RemoveExtraSlash` on and a rule denying the prefix `/admin`:

| Request | Result |
|---|---|
| `//admin/users` | 200, handler reached |
| `/%2Fadmin/users` | 200, handler reached |
| `/admin//users` | 403 |

With the D13 refusal applied, all three answer 400.
