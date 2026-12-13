"""ti reset tokens revocation"""
revision = "0003"
down_revision = '0002'
from alembic import op
import sqlalchemy as sa

def upgrade():
    # users.username: 0001 created a UNIQUE constraint + a plain index; the model wants one UNIQUE index.
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_constraint("users_username_key", "users", type_="unique")
        op.drop_index("ix_users_username", table_name="users")
        op.create_index("ix_users_username", "users", ["username"], unique=True)
    # schema changes for this revision
    op.create_table('provider_credentials',
    sa.Column('provider', sa.String(length=16), nullable=False),
    sa.Column('secret_encrypted', sa.Text(), nullable=False),
    sa.Column('last_test_status', sa.String(length=24), nullable=True),
    sa.Column('last_test_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('updated_by', sa.Uuid(), nullable=True),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('provider')
    )
    op.create_table('revoked_tokens',
    sa.Column('jti', sa.String(length=64), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('jti')
    )
    op.create_index(op.f('ix_revoked_tokens_expires_at'), 'revoked_tokens', ['expires_at'], unique=False)
    op.create_table('threat_intelligence',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('indicator', sa.String(length=64), nullable=False),
    sa.Column('indicator_type', sa.String(length=16), nullable=False),
    sa.Column('provider', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('flagged', sa.Boolean(), nullable=True),
    sa.Column('result', sa.JSON(), nullable=False),
    sa.Column('note', sa.String(length=500), nullable=True),
    sa.Column('created_by', sa.Uuid(), nullable=True),
    sa.Column('checked_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_threat_intelligence_flagged'), 'threat_intelligence', ['flagged'], unique=False)
    op.create_index(op.f('ix_threat_intelligence_indicator'), 'threat_intelligence', ['indicator'], unique=False)
    op.create_index(op.f('ix_threat_intelligence_provider'), 'threat_intelligence', ['provider'], unique=False)
    op.create_table('password_reset_tokens',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('created_by', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash')
    )
    op.create_index(op.f('ix_password_reset_tokens_user_id'), 'password_reset_tokens', ['user_id'], unique=False)
    # end of schema changes

def downgrade():
    # schema changes for this revision
    op.drop_index(op.f('ix_password_reset_tokens_user_id'), table_name='password_reset_tokens')
    op.drop_table('password_reset_tokens')
    op.drop_index(op.f('ix_threat_intelligence_provider'), table_name='threat_intelligence')
    op.drop_index(op.f('ix_threat_intelligence_indicator'), table_name='threat_intelligence')
    op.drop_index(op.f('ix_threat_intelligence_flagged'), table_name='threat_intelligence')
    op.drop_table('threat_intelligence')
    op.drop_index(op.f('ix_revoked_tokens_expires_at'), table_name='revoked_tokens')
    op.drop_table('revoked_tokens')
    op.drop_table('provider_credentials')
    # end of schema changes
