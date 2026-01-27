from fastapi import FastAPI, Response, Body, HTTPException, Security, Depends
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader, APIKeyCookie
from pydantic import BaseModel
from pathlib import Path
import ssl
import uvicorn
import logging
import sys
import os

from etc.papix import papiHandler
from etc.sshHelpers import simpleSSHClient, cleanErrorMessage
from etc.config import settings

class sessionbody(BaseModel):
    username: str
    password: str
    services: list | None = ['platform']

class sessionResponse(BaseModel):
    username         : str
    services         : list
    timeout_absolute : int
    timeout_inactive : int
   
class userToken(BaseModel):
    session         : str | None = None
    csrftoken       : str | None = None
    username        : str
    is_privileged   : bool
    zone_id         : str
    zone_path       : str     
    groups          : list[str]

class linkBody(BaseModel):
    target_path : str
    source_path : str

class linkResponse(BaseModel):
    message : str

class enumRequest(BaseModel):
    path : str

class enumResponse(BaseModel):
    links : list
    LIN : str

app = FastAPI(title=settings.this_app.TITLE, version=settings.this_app.VERSION, debug=settings.this_app.debug)

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyCookie

session_cookie  = APIKeyCookie(name=settings.SESSION_COOKIE_NAME, auto_error=False)
csrf_token      = APIKeyHeader(name="X-CSRF-Token", auto_error=False)

# this one is potentially slow as it retrieves date from the connected clusters with several PAPI calls and processes them.
# Implement some form of caching eg. using aiocache and a redis instance.

async def validate_user(
    session_id: str | None = Depends(session_cookie),
    csrf_token: str | None = Depends(csrf_token),
) -> userToken:
    """
    Validates the current user by checking if the session cookie and CSRF token are valid,
    and if the user has the required privileges and is in a required access zone.

    Parameters:
        session_id (str | None): The session cookie.
        csrf_token (str | None): The CSRF token.

    Returns:
        userToken: A userToken object containing the session ID, CSRF token, username, is_privileged flag, zone ID, zone path, and list of groups the user is a member of.
    """
    # List of required privileges
    privilegeList   : list    = settings.this_app.privileges
    # List of required access zones
    zoneList        : list    = settings.remote_powerscale.zones
    
    logging.debug(f"Validating user: {session_id}")
    # Create a papiHandler object
    papi = papiHandler(host=settings.remote_powerscale.hostname,
                       port=settings.remote_powerscale.papi_port,
                       papiVersion=settings.PAPI_VERSION,
                       userAgent=app.title + "/" + app.version, 
                       verify=False)
    # Set the session cookie and CSRF token
    papi.setCookie(session_id, csrf_token)
    # Get the current session data
    status, sessionData = await papi.getSession()
    if status != 200:
        # If the session data is invalid, raise an HTTPException
        raise HTTPException(status_code=status, detail=sessionData.get('message'))
    else:
        # Unpack the username from the session data
        username = sessionData.get('username', "")
        logging.debug(f"Unpacked username: {username}")
        # Get the token data
        status, ntoken = await papi.getToken()
        logging.debug(f"Status code: {status} - Token data: {ntoken}")
        if status == 200:
            # Unpack the privileges from the token data
            tokenPrivs = [x['id'] for x in ntoken.get('ntoken', {}).get('privilege', {}) if x['permission'] != '-']
            # Check if the user has the required privileges
            is_privileged = all(priv in tokenPrivs for priv in privilegeList)
            logging.debug(f"Privileges from config: {privilegeList}")
            logging.debug(f"Privileges from token: {tokenPrivs}")

            if not is_privileged:
                # If the user does not have the required privileges, raise an HTTPException
                raise HTTPException(status_code=403, detail=f"User: '{username}' does not have the required privileges.")
            else :
                logging.debug(f"User: {username} has the required privileges.")
            
            # Get the zone ID from the token data
            zone_id = ntoken.get('ntoken', {}).get('zone_id', None)
            if zone_id not in zoneList :
                # If the user is not in a required access zone, raise an HTTPException
                raise HTTPException(status_code=403, detail=f"User: '{username}' is not in the required access zone.")
            else :
                logging.debug(f"User: {username} is in a required zone.") 
            
            # Get the user's groups
            status, user_groups = await papi.getGroups(username)
            if status != 200:
                # If the user's groups are invalid, raise an HTTPException
                raise HTTPException(status_code=status, detail=user_groups.get('message'))
            logging.debug(f"Unpacked groups: {user_groups} - {type(user_groups)}")

            # Check if the user is a member of a required group
            if not(not settings.this_app.group or settings.this_app.group in user_groups) :
                logging.debug(f"User: {username} is not member of a required group.")
                raise HTTPException(status_code=403, detail=f"Forbidden.")

            # Get the zone data
            status, zoneData = await papi.getZone(zone_id)
            if status != 200:
                # If the zone data is invalid, raise an HTTPException
                raise HTTPException(status_code=status, detail=zoneData.get('message'))
            else:
                logging.debug(f"Unpacked zone_path: {zoneData.get('path')}")   
            
            # Create a userToken object
            userInfo : userToken = {
                "session"       : session_id,
                "csrftoken"     : csrf_token,
                "username"      : username,
                "is_privileged" : is_privileged,
                "zone_id"       : zone_id,
                "zone_path"     : zoneData.get('path'),
                "groups"        : user_groups
            }
            logging.debug(f"User info: {userInfo}")
            return userToken(**userInfo)
        else :
            raise HTTPException(status_code=status, detail=ntoken.get('message'))
          

@app.get("/test", response_model=userToken, status_code=200, include_in_schema=False)
async def test(
    session     : str   = Security(APIKeyCookie(name=settings.SESSION_COOKIE_NAME)),
    csrfToken   : str   = Security(APIKeyHeader(name="X-CSRF-Token")),
    userToken   : userToken  = Depends(validate_user)
) -> dict :
    """
    Retrieves the current session.

    Parameters:
        session (str): The session cookie.
        csrfToken (str): The CSRF token.

    Returns:
        dict: A dictionary containing the session, csrfToken, username and isPrivileged.

    Raises:
        HTTPException: If the session is not active or if the session does not have the required privileges.
    """
    # Create the response body
    respBody = {
        "username"      : userToken.username,  # The username
        "is_privileged" : userToken.is_privileged,  # If the user is privileged
        "zone_id"       : userToken.zone_id,  # The access zone ID
        "zone_path"     : userToken.zone_path,  # The access zone path
        "groups"        : userToken.groups  # The groups the user is a member of
    }
    if app.debug :
        respBody.update(
            {
                "session"       : session,   # The session cookie
                "csrftoken"     : csrfToken  # The CSRF token
            }
        )
    return respBody

@app.post("/session", 
          response_model=sessionResponse, status_code=201)
async def create_session(sessionJson: sessionbody) :
    """
    Creates a new session to the specified host.

    Parameters:
        sessionJson (sessionbody): The JSON payload containing the username and password.

    Returns:
        Response: A JSON response containing the session Information.
        Headers:  A dictionary containing the session cookie and CSRF token.

    Note:
        This endpoint requires the username and password to be passed in the request body.

    Raises:
        HTTPException: If authentication fails.
    """
    # Get the session and csrf token from the PAPI
    papi = papiHandler(host=settings.remote_powerscale.PAPI_hostname,
                       port=settings.remote_powerscale.papi_port,
                       userAgent=app.title + "/" + app.version, 
                       verify=False)
    username = sessionJson.username
    password = sessionJson.password
    stat, session_cookies , upstream_headers, data = await papi.SessionConnect(username, password)
    
    # Check the status code
    if stat != 201 :
        raise HTTPException(status_code=stat, detail=data.get('message'))
    
    # Create a session response object
    else :
        sessionresp = sessionResponse(**data) # Only here to validate against the pydantic model
        if app.debug :
            data.update({"isisessid" : session_cookies.get("isisessid"), "x-csrf-token" : session_cookies.get("isicsrf")})
        logging.info(f"Session created for user: {sessionresp.username}")
        resp = JSONResponse(content=data, status_code=stat)

        # Copy response headers except hop-by-hop and Set-Cookie (handle Set-Cookie separately)
        for k, v in upstream_headers.items():
            kl = k.lower()
            if kl in {"content-length", "transfer-encoding", "connection"}:
                continue
            if kl == "set-cookie":
                continue
            resp.headers[k] = v

        for setCookieValue in upstream_headers.get_list("set-cookie"):
            resp.headers.append( "Set-Cookie", setCookieValue )  
        logging.debug(f"Response headers: {resp.headers}")
    return resp

@app.delete("/session", status_code=204,
            responses={ 204: { "description": "No Content" } }) 
async def delete_session(
    session: str = Security(APIKeyCookie(name=settings.SESSION_COOKIE_NAME)), 
    csrfToken: str = Security(APIKeyHeader(name="X-CSRF-Token"))
) -> Response:
    """
    Deletes the current session.

    Parameters:
        session (str): The session cookie.
        csrfToken (str): The CSRF token.

    Returns:
        Response: A response object containing the response data returned by the target server. Usually an empty response.

    Note:
        This endpoint requires the session cookie and CSRF token to be passed in the request headers.
    """
    logging.debug(f"Deleting session: {session}")
    papi = papiHandler(host=settings.remote_powerscale.PAPI_hostname,
                       port=settings.remote_powerscale.papi_port,
                       userAgent=app.title + "/" + app.version, 
                       verify=False)
    papi.setCookie(session, csrfToken)
    status, data = await papi.deleteSession()

    if status != 204 :
        raise HTTPException(status_code=status, detail=data.get('message'))
    # Return an empty response
    return Response(content=None, status_code=status)

@app.get("/session", responses={ 200: { "description": "OK", "model": sessionResponse } })
async def get_session(
    session   : str = Security(APIKeyCookie(name=settings.SESSION_COOKIE_NAME)),
    csrfToken : str = Security(APIKeyHeader(name="X-CSRF-Token"))
) -> sessionResponse:
    """
    Retrieves the current session.

    Parameters:
        session (str): The session cookie.
        csrfToken (str): The CSRF token.

    Returns:
        sessionResponse: A JSON response containing the current session.

    Raises:
        HTTPException: If the request failed, it raises an HTTPException with the appropriate error code and message.
    """
    # Get the current session
    papi = papiHandler(host=settings.remote_powerscale.PAPI_hostname,
                       port=settings.remote_powerscale.papi_port,
                       userAgent=app.title + "/" + app.version, 
                       verify=False)
    papi.setCookie(session, csrfToken)
    logging.debug(f"Session: {session}")
    status, data = await papi.getSession()
    if status != 200:
        raise HTTPException(status_code=status, detail=data.get('message'))
    else :
        # Create a sessionResponse object from the data
        resp = sessionResponse(**data)
    # Return the sessionResponse as JSON
    return JSONResponse(content=resp.model_dump(), status_code=status)

@app.post("/link/create", status_code=201, 
          responses={ 201: { "description": "Created", "model": linkResponse} } )
async def create_link(
    request: linkBody, 
    symbolic: bool = False, 
    session: str      = Security(APIKeyCookie(name=settings.SESSION_COOKIE_NAME)), 
    csrfToken: str    = Security(APIKeyHeader(name="X-CSRF-token")), 
    currUser: userToken = Depends(validate_user)
    ) -> linkResponse:
    """
    Creates a hard or symbolic link between two paths.

    Parameters:
        request (dict): The JSON payload containing the source and target paths.
        symbolic (bool): If True, create a symbolic link. Defaults to False.

    Returns:
        linkResponse: A JSON response containing the created link's LIN number and paths.

    Raises:
        HTTPException: If the request failed, it raises an HTTPException with the appropriate error code and message.
    """
    symlink = '-s' if symbolic else ''
    target_path = request.target_path 
    source_path = request.source_path

    # Check if the user has access to the target path and avoid the link to cross Access Zones
    checkPath(target_path, currUser.zone_path, settings.this_app.pathlist)
    checkPath(source_path, currUser.zone_path, settings.this_app.pathlist)

    # Perform the command via SSH
    command = f'ln -v {symlink} {target_path} {source_path}'
    status, sshResponse = await simpleSSHClient(command, 
                                               hostname=settings.remote_powerscale.hostname, 
                                               port=settings.remote_powerscale.ssh.port, 
                                               username=settings.remote_powerscale.ssh.user, 
                                               password=settings.ssh_user_password, 
                                               private_key_file=settings.remote_powerscale.ssh.private_key_path, 
                                               timeout=settings.remote_powerscale.ssh.timeout)
    
    # Handle errors
    if not status:
        if 'No such' in sshResponse['error']:
            http_status = 404
        elif 'Permission denied' in sshResponse['error']:
            http_status = 403
        elif 'File exists' in sshResponse['error']:
            http_status = 409
        elif 'Is a directory' in sshResponse['error']:
            http_status = 400
        else:
            http_status = 500
        logging.error(f"User: {currUser.username} - Failed to create link: {source_path} -> {target_path} - Error: {sshResponse}")
        raise HTTPException(status_code=http_status, detail=sshResponse.get('error'))
    else:
        http_status = 201 
        logging.info(f"User: {currUser.username} - Link created: {source_path} -> {target_path} successfully.")
    return linkResponse(**sshResponse)

@app.get("/link/enumerate", response_model=enumResponse, status_code=200)
async def enum_links(request: enumRequest, max_paths: int = 1000, 
                    session: str    = Security(APIKeyCookie(name=settings.SESSION_COOKIE_NAME)), 
                    csrfToken: str  = Security(APIKeyHeader(name="X-CSRF-token")),
                    currToken: userToken = Depends(validate_user)
                    ) :
    """
    Enumerate hard links in a path.

    Parameters:
        request (dict): The JSON payload containing the path to enumerate.
        max_paths (int): The maximum number of paths to return. Defaults to 1000.

    Returns:
        Response: A JSON response containing the hard link's LIN number and paths.

    Raises:
        HTTPException: If the request failed, it raises an HTTPException with the appropriate error code and message.
    """
    path = request.path
    checkPath(path, currToken.zone_path, settings.this_app.pathlist)

    # Set the maximum number of paths to return
    max_path = 1000 if max_paths > 1000 else max_paths

    # Construct the command to execute on the remote server
    command = f"""[[ -d {path} ]] && echo "isDirectory" >&2 || sudo isi get --max-path {max_paths} -dL $(printf '%X' $(stat -f '%i' {path})) | awk '{{print $6"\\n"$8}}' """

    # Execute the command on the remote server
    success , sshResponse = await simpleSSHClient(command, 
                                            hostname=settings.remote_powerscale.hostname, 
                                            port=settings.remote_powerscale.ssh.port, 
                                            username=settings.remote_powerscale.ssh.user, 
                                            password=settings.ssh_user_password, 
                                            private_key_file=settings.remote_powerscale.ssh.private_key_path, 
                                            timeout=settings.remote_powerscale.ssh.timeout)

    logging.debug(f"Response from simpleSSHClient: {sshResponse}")

    # Handle errors
    if not success :
        if 'FileNotFoundError' in sshResponse['error'] : 
            http_status = 404
            err_response = cleanErrorMessage(sshResponse['error'], "FileNotFoundError")
        elif 'No such file or directory' in sshResponse['error'] : 
            http_status = 404
            err_response = cleanErrorMessage(sshResponse['error'], "No such file or directory")
        elif 'isDirectory' in sshResponse['error'] : 
            http_status = 400
            err_response = "Cannot enumerate a directory."
        elif 'Permission denied' in sshResponse['error'] : 
            http_status = 403
            err_response = cleanErrorMessage(sshResponse['error'], "Permission denied")
        else : 
            http_status = 500  
            err_response = "Uncaught error condition while enumerating."
        logging.error(f"User: {currToken.username} - Failed to enumerate links for file: {path} - Error: {sshResponse['error']}")
        raise HTTPException(status_code=http_status, detail=err_response) 
    else :
    # Handle successful response
        http_status = 200
        LIN = sshResponse['message'].split('\n')[0]
        response = sshResponse['message'].replace(LIN + '\n', '')
        final_response = { "lin" : LIN, "links" : list(response.split('\n')) }
        response = JSONResponse(content=final_response, status_code=http_status)
    return response

def checkPath(path : str, zonePath : str = None, pathFilter : list = None) :
    """
    Validate a file path against a set of criteria.

    Parameters:
        path (str): The file path to validate.
        zonePath (str): The zone path that the file path must be in. Defaults to None.
        pathFilter (list): A list of file paths that are forbidden. Defaults to None.

    Raises:
        HTTPException: If the file path does not start with a '/', is not in the zone path, or matches a forbidden filter.
    """
    if not path.startswith('/') :
        raise HTTPException(status_code=400, detail="File path must start with a '/'")
    if zonePath and not path.startswith(zonePath) :
        raise HTTPException(status_code=400, detail=f"File path must be in zone path. ({zonePath})")
    if not path.startswith('/ifs') :    
        raise HTTPException(status_code=400, detail="All files must live under '/ifs'")
    if pathFilter :
        if not any([path.startswith(filter) for filter in pathFilter]) :
            logging.debug(f"Accessing file path: {path} outside of any allowed path.")
            raise HTTPException(status_code=403, detail="Forbidden.")

if __name__ == "__main__":
    # Run the FastAPI app
    os.chdir(Path(__file__).parent.resolve()) # change to Working_dir

    try :
        uvicorn.run(app, host="0.0.0.0", 
                    port=settings.this_app.port, 
                    log_config="log_conf.yaml",
                    ssl_certfile=settings.this_app.ssl.certfile, 
                    ssl_keyfile=settings.this_app.ssl.keyfile,
                    ssl_keyfile_password=settings.ssl_key_passphrase,
                    ssl_cert_reqs=ssl.CERT_NONE,
                    ssl_version=ssl.PROTOCOL_TLSv1_2
                    )
    except FileNotFoundError as e:
        print(f"{e.strerror}: {e.filename}", file=sys.stderr)
        exit(1)
