from fastapi import Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session


class Page:
    def __init__(self, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
        self.page, self.size = page, page_size


def row(obj, *exclude: str) -> dict:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns if c.name not in exclude}


def ok(data, **meta) -> dict:
    return {"data": data, "meta": meta} if meta else {"data": data}


def paginate(db: Session, query, page: Page, serialise=row) -> dict:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    items = db.scalars(query.limit(page.size).offset((page.page - 1) * page.size))
    return ok([serialise(i) for i in items], page=page.page, page_size=page.size, total=total)
