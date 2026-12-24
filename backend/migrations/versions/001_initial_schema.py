from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="001_initial_schema"
down_revision=None
branch_labels=None
depends_on=None
def upgrade():
    # Keep migration portable: create the complete current ORM schema.
    from backend.app.database.models import Base
    bind=op.get_bind()
    Base.metadata.create_all(bind=bind)
def downgrade():
    from backend.app.database.models import Base
    bind=op.get_bind()
    Base.metadata.drop_all(bind=bind)
