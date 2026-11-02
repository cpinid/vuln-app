from pydantic import BaseModel


class GroupResponse(BaseModel):
    id: int
    name: str
    connection: str
    agent_count: int

class UserGroupsResponse(BaseModel):
    id: int
    groups: list[int]