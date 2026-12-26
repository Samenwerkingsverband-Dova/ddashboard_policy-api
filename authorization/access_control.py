
import logging

from pydantic import BaseModel, field_validator
from typing import Union, Optional
from fastapi import Header, Request
from db_helper import db_helper
from fastapi import HTTPException
from authorization.jwt_auth import TokenError, verify_authorization_header

class ACL(BaseModel):
    is_admin: bool
    is_allowed_to_edit: bool
    allowed_to_change_geometry_operator_modality_limit: bool
    municipalities: set = set()
    operators: set = set()

    @field_validator("municipalities", "operators", mode="before")
    @classmethod
    def _none_to_empty_set(cls, value):
        # DB columns can be NULL; treat that as "no access" rather than None.
        return value if value is not None else set()

class User(BaseModel):
    email: str
    token: str
    acl: ACL

def get_user_acl(cur, token):
    result = verify_authorization_header(token)
    email = result["email"]
    return query_acl(cur, email), email

async def get_current_user(request: Request, authorization: Union[str, None] = Header(None)):
    if "jwt" in request.query_params:
        raise HTTPException(401, "invalid authorization.")
    if not authorization:
        raise HTTPException(401, "authorization header missing.")
    with db_helper.get_resource() as (cur, _):
        try:
            result, email = get_user_acl(cur, authorization)
            return User(
                email=email,
                token=authorization,
                acl=result
            )
        except TokenError:
            raise HTTPException(401, "invalid authorization.")
        except HTTPException as e:
            logging.warning(f"HTTPException while retrieving user ACL: {e.detail}")
            raise e
        except Exception as e:
            logging.exception("Error while retrieving user ACL")
            raise HTTPException(status_code=500, detail="DB problem, check server log for details.")

def query_acl(cur, email):
    stmt = """
    SELECT user_id, type_of_organisation, 
    privileges, data_owner_of_municipalities, data_owner_of_operators
    FROM user_account 
    JOIN organisation USING(organisation_id) 
    WHERE user_id = %s;
    """

    cur.execute(stmt, (email,))
    if cur.rowcount < 1:
        raise HTTPException(status_code=403, detail="User is not known in ACL")
    
    user = cur.fetchone()
    is_allowed_to_edit = user["type_of_organisation"] == "ADMIN" or "MICROHUB_EDIT" in user["privileges"]
    allowed_to_change_geometry_operator_modality_limit =  user["type_of_organisation"] == "ADMIN" or "ORGANISATION_ADMIN" in user["privileges"]
    acl_user = ACL(
        is_admin = user["type_of_organisation"] == "ADMIN",
        municipalities = user["data_owner_of_municipalities"],
        operators = user["data_owner_of_operators"],
        is_allowed_to_edit=is_allowed_to_edit,
        allowed_to_change_geometry_operator_modality_limit=allowed_to_change_geometry_operator_modality_limit
    )
    return acl_user
