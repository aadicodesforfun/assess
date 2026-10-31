#ifndef CONFIG_H
#define CONFIG_H

/* API key and default model (~/.assess_config, ~/.assess_model) */
void        save_api_key(const char *key);
void        save_model(const char *model);
const char *get_stored_api_key(void);
const char *get_default_model(void);

/* Fix history (~/.assess_history) */
void add_to_history(const char *original, const char *fixed, const char *tag);
void show_history(int limit);
void clear_history(void);

/* Audit log (~/.assess_audit) */
void audit_log(const char *cmd, int exit_code);

#endif /* CONFIG_H */
