CREATE TABLE "auth_replays" (
	"init_data_hash" text PRIMARY KEY NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"token_hash" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "sessions_token_hash_unique" UNIQUE("token_hash")
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"telegram_id" bigint NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_login_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_telegram_id_unique" UNIQUE("telegram_id")
);
--> statement-breakpoint
CREATE TABLE "vault_entries" (
	"id" uuid NOT NULL,
	"owner_id" uuid NOT NULL,
	"vault_id" uuid NOT NULL,
	"envelope" text NOT NULL,
	"format_version" smallint DEFAULT 1 NOT NULL,
	"revision" integer DEFAULT 1 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "vault_entries_owner_id_vault_id_id_pk" PRIMARY KEY("owner_id","vault_id","id"),
	CONSTRAINT "vault_entries_revision_positive" CHECK ("vault_entries"."revision" >= 1),
	CONSTRAINT "vault_entries_format_version_supported" CHECK ("vault_entries"."format_version" = 1),
	CONSTRAINT "vault_entries_envelope_length" CHECK (char_length("vault_entries"."envelope") between 40 and 131072)
);
--> statement-breakpoint
CREATE TABLE "vaults" (
	"id" uuid NOT NULL,
	"owner_id" uuid NOT NULL,
	"wrapped_key" text NOT NULL,
	"wrapped_key_revision" integer DEFAULT 1 NOT NULL,
	"write_key" text NOT NULL,
	"sealed_write_key" text NOT NULL,
	"recovery_envelope" text,
	"recovery_revision" integer DEFAULT 0 NOT NULL,
	"format_version" smallint DEFAULT 1 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "vaults_owner_id_id_pk" PRIMARY KEY("owner_id","id"),
	CONSTRAINT "vaults_owner_id_unique" UNIQUE("owner_id"),
	CONSTRAINT "vaults_wrapped_key_revision_positive" CHECK ("vaults"."wrapped_key_revision" >= 1),
	CONSTRAINT "vaults_format_version_supported" CHECK ("vaults"."format_version" = 1),
	CONSTRAINT "vaults_wrapped_key_length" CHECK (char_length("vaults"."wrapped_key") = 119),
	CONSTRAINT "vaults_write_key_length" CHECK (char_length("vaults"."write_key") = 122),
	CONSTRAINT "vaults_sealed_write_key_length" CHECK (char_length("vaults"."sealed_write_key") between 40 and 1024),
	CONSTRAINT "vaults_recovery_consistent" CHECK (("vaults"."recovery_envelope" is null and "vaults"."recovery_revision" = 0) or ("vaults"."recovery_envelope" is not null and "vaults"."recovery_revision" >= 1 and char_length("vaults"."recovery_envelope") = 104))
);
--> statement-breakpoint
CREATE TABLE "write_challenges" (
	"owner_id" uuid NOT NULL,
	"nonce" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	CONSTRAINT "write_challenges_owner_id_nonce_pk" PRIMARY KEY("owner_id","nonce")
);
--> statement-breakpoint
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "vault_entries" ADD CONSTRAINT "vault_entries_owner_vault_fk" FOREIGN KEY ("owner_id","vault_id") REFERENCES "public"."vaults"("owner_id","id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "vaults" ADD CONSTRAINT "vaults_owner_id_users_id_fk" FOREIGN KEY ("owner_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_challenges" ADD CONSTRAINT "write_challenges_owner_id_users_id_fk" FOREIGN KEY ("owner_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "auth_replays_expires_at_idx" ON "auth_replays" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "sessions_user_id_idx" ON "sessions" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "sessions_expires_at_idx" ON "sessions" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "write_challenges_expires_at_idx" ON "write_challenges" USING btree ("expires_at");--> statement-breakpoint
-- Defence in depth, enforced by the database itself (hand-written; drizzle-kit does not model triggers).
-- The write-authorisation key pair is set once, at vault creation, and can never change or be
-- cleared; counters never go backwards; a configured recovery envelope can be replaced (by a
-- signed request, enforced in the API) but never removed.
CREATE FUNCTION "vaults_protect_keys"() RETURNS trigger AS $$
BEGIN
  IF NEW."write_key" IS DISTINCT FROM OLD."write_key" OR NEW."sealed_write_key" IS DISTINCT FROM OLD."sealed_write_key" THEN
    RAISE EXCEPTION 'vault write key is immutable';
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" OR NEW."owner_id" IS DISTINCT FROM OLD."owner_id" THEN
    RAISE EXCEPTION 'vault identity is immutable';
  END IF;
  IF NEW."wrapped_key_revision" < OLD."wrapped_key_revision" OR NEW."recovery_revision" < OLD."recovery_revision" THEN
    RAISE EXCEPTION 'revisions cannot decrease';
  END IF;
  IF OLD."recovery_envelope" IS NOT NULL AND NEW."recovery_envelope" IS NULL THEN
    RAISE EXCEPTION 'recovery envelope cannot be removed';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
--> statement-breakpoint
CREATE TRIGGER "vaults_protect_keys" BEFORE UPDATE ON "vaults"
FOR EACH ROW EXECUTE FUNCTION "vaults_protect_keys"();
