from pydantic import BaseModel
import httpx
import json 

class papiHandler:

    class CookiePolicy(BaseModel):
        key : str 
        value : str 
        path : str 
        samesite : str
        secure : bool
        httponly : bool
        @classmethod
        def from_dict(cls, data: dict):
            return cls(**data)

    def __init__(self, host : str, port : int = 8080, papiVersion : int = 18, userAgent : str = "TEST/1.0", **kwargs) -> None:
        """
        Initialize the papiHandler object.

        Parameters
        ----------
        host : str
            The hostname or IP address of the target server.
        port : int, optional
            The port number to use when connecting to the target server. Defaults to 8080.
        papiVersion : int, optional
            The PAPI version to use when connecting to the target server. Defaults to 18.
        userAgent : str, optional
            The User-Agent string to use when connecting to the target server. Defaults to "TEST/1.0".
        **kwargs : dict
            Additional keyword arguments to pass to the http.client.HTTPSConnection constructor.

        """
        self.host = host + f':{port}'
        self.papiVersion = papiVersion
        self.kwargs = kwargs
        self.cookies = httpx.Cookie()
        self.headers : httpx.Headers = { 
            # Set the content-type of the request to application/json
            'content-type': "application/json",
            # Set the User-Agent string of the request
            'User-Agent': userAgent,
            # Set the Referer of the request to the target server
            'Referer': f'https://{self.host}',
            # Set the X-CSRF-token of the request to the value of the isicsrf cookie
            'X-CSRF-token': self.cookies.get('isicsrf', "EMPTY")
            }

    async def SessionConnect(self, username : str, password : str, services : list = ['platform']) -> tuple:
        """
        Establish a new session with the target server.

        Parameters
        ----------
        username : str
            The username to use when establishing the session.
        password : str
            The password to use when establishing the session.
        services : list, optional
            A list of services to access with the established session. Defaults to ['platform'].

        Returns
        -------
        session_cookie : str
            The session cookie returned by the server.
        csrfToken : str
            The CSRF token returned by the server.
        data : dict
            A dictionary containing the response data returned by the server.
        """
        payload = json.dumps(
            {
                "username": username,
                "password": password,
                "services": services
            }
        )
        async with httpx.AsyncClient(**self.kwargs) as connection:
            connection.headers.update(self.headers)
            res = await connection.post(f'https://{self.host}/session/1/session', data=payload)
        data = res.read()
        self.cookies.extract_cookies(res)
        self.headers.update({'X-CSRF-Token': self.cookies.get('isicsrf', "EMPTY")})
        cookieJar = []
        for cookie in res.headers.get_list('Set-Cookie'):
            cookieJar.append(self.cookieParser(cookie))
        return res.status_code, self.cookies, cookieJar, json.loads(data.decode("utf-8"))
    
    def cookieParser(self, cookie: str) -> CookiePolicy:
        """
        Parse the cookie string and return a CookiePolicy object.

        Parameters
        ----------
        cookie : str
            The cookie string to parse.

        Returns
        -------
        CookiePolicy
            A CookiePolicy object containing the parsed cookie data.
        """
        CookieTmp = cookie.split(';')
        CookieJar = {}
        for item in CookieTmp:
            if 'isisessid' in item.split('=')[0] or 'isicsrf' in item.split('=')[0]:
                # Parse the isisessid or isicsrf cookie
                CookieJar.update({'key': item.split('=')[0].strip(), 'value' : item.split('=')[1]})
            else :
                # Parse the other cookie parameters
                CookieJar.update({item.split('=')[0].lower().strip() : item.split('=')[1] if len(item.split('=')) > 1 else True})
        # Return the parsed cookie data as a CookiePolicy object
        return self.CookiePolicy.from_dict(CookieJar)

    async def getSession(self) -> tuple:
        return await self.sendPAPIRequest('/session/1/session', 'GET')
        
    async def deleteSession(self) -> tuple:
        return await self.sendPAPIRequest('/session/1/session', 'DELETE')
    
    def setCookie(self, cookie, csrfToken) -> None:
        self.cookies.update({'isisessid': cookie, 'isicsrf': csrfToken })
        self.headers.update({'X-CSRF-Token': self.cookies.get('isicsrf', "EMPTY")})

    async def getToken(self) -> tuple:
        """
        Retrieves the current authentication token from the target server.

        Returns
        -------
        tuple
            A tuple containing the HTTP status code and the response data returned by the target server.
        """
        return await self.sendPAPIRequest(f'/platform/{self.papiVersion}/auth/id', 'GET')
    
    async def getZone(self, zone_id) -> tuple:
        """
        Retrieve a zone by its ID.

        Parameters
        ----------
        zone_id : int
            The ID of the zone to retrieve.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : dict
            A dictionary containing the response data returned by the target server.
        """
        status, data = await self.sendPAPIRequest(f'/platform/{self.papiVersion}/zones/{zone_id}', 'GET')
        return status, data.get('zones', [])[0] if status == 200 else data
    
    async def getGroups(self, username : str) -> tuple:
        """
        Retrieve a list of groups that the specified user is a member of.

        Parameters
        ----------
        username : str
            The username to retrieve the groups for.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        groups : list
            A list of group names that the user is a member of, or the response data if the request was unsuccessful.
        """
        status, data = await self.sendPAPIRequest(f'/platform/{self.papiVersion}/auth/users/{username}/member_of', 'GET')
        groups = []
        for group in data.get('member_of', []):
            groups.append(group['name'])
        return status, groups if status == 200 else data
            
    async def sendPAPIRequest(self, path, method, data=None, **kwargs):
        """
        Sends a request to the PAPI server.

        Parameters
        ----------
        path : str
            The path of the PAPI request.
        method : str
            The HTTP method to use for the request.
        data : bytes, optional
            The data to send with the request.
        **kwargs
            Additional keyword arguments to pass to the request.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : dict or None
            The response data returned by the target server, or None if the request was unsuccessful.
        """
        async with httpx.AsyncClient(**self.kwargs) as connection:
            connection.cookies.update(self.cookies)
            connection.headers.update(self.headers)
            res = await connection.request(method.upper(), f'https://{self.host}{path}', data=data, **kwargs)
        try :
            res.raise_for_status()
        except httpx.HTTPError as e:
            return e.response.status_code, { "message": e.response.reason_phrase }
        return res.status_code, json.loads(res.read()) if res.content else None
