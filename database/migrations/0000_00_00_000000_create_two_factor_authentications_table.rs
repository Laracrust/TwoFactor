use laravel::db::AnyTransaction;

/// Creates the `two_factor_authentications` table that the `TwoFactorAuthentication` model reads.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("two_factor_authentications", |table| {
            table.id();
            table.morphs("authenticatable");
            table.unique(["authenticatable_type", "authenticatable_id"]);
            table.text("shared_secret");
            table.timestamp("enabled_at").nullable();
            table.string("label");
            table.tiny_integer("digits").unsigned().default(6);
            table.tiny_integer("seconds").unsigned().default(30);
            table.tiny_integer("window").unsigned().default(0);
            table.string("algorithm").length(16).default("sha1");
            table.text("recovery_codes").nullable();
            table.timestamp("recovery_codes_generated_at").nullable();
            table.json("safe_devices").nullable();
            table.timestamps();
        })
        .await
}
