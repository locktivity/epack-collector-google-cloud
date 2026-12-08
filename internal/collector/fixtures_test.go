package collector

const kitToken = "kit-access-token-0123456789"

func kitConfig() map[string]any {
	return map[string]any{
		"auth_mode":      AuthAccessToken,
		"project_ids":    []any{"epack-sbx-main", "epack-sbx-secured", "epack-sbx-denied"},
		"level":          "audit",
		"parallel_reads": 1,
	}
}

func kitSecrets() map[string]string {
	return map[string]string{accessTokenEnv: kitToken}
}
