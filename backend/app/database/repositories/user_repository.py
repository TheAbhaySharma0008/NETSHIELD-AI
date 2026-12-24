"""User repository."""
from backend.app.database.models.user import UserModel
class UserRepository:
    def __init__(self,session): self.session=session
    def save(self,user):
        m=self.session.query(UserModel).filter_by(id=user.id).first()
        if m: m=UserModel.from_domain(user); self.session.merge(m)
        else: self.session.add(UserModel.from_domain(user))
        self.session.commit(); return user
    def get_by_id(self,user_id):
        m=self.session.query(UserModel).filter_by(id=user_id).first(); return m.to_domain() if m else None
    def get_by_username(self,username):
        m=self.session.query(UserModel).filter_by(username=username).first(); return m.to_domain() if m else None
    def get_by_email(self,email):
        m=self.session.query(UserModel).filter_by(email=email).first(); return m.to_domain() if m else None
    def list_users(self,limit=100,offset=0):
        q=self.session.query(UserModel).order_by(UserModel.username); total=q.count(); rows=q.limit(min(limit,500)).offset(offset).all()
        return [r.to_domain() for r in rows],total
