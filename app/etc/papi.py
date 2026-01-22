import http.client
import json

class papiConnection:
    def __init__(self, host, **kwargs):
        """
        Initialize the papiConnection object.

        Parameters
        ----------
        host : str
            The hostname or IP address of the target server.
        **kwargs : dict
            Additional keyword arguments to pass to the http.client.HTTPSConnection constructor.

        """
        self.host = host
        self.kwargs = kwargs
        self.connection = None
        self.headers = {}

    def __enter__(self):
        self.connection = http.client.HTTPSConnection(self.host, **self.kwargs)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.connection:
            self.connection.close()

    def SessionConnect(self, username, password):
        """
        Establish a new session with the target server.

        Parameters
        ----------
        username : str
            The username to use when establishing the session.
        password : str
            The password to use when establishing the session.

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
            "services": ["platform"]
            })
        headers = { 'content-type': "application/json" }
        self.connection.request("POST", "/session/1/session", payload, headers)
        res = self.connection.getresponse()
        data = res.read()
        cookies = []
        setCookie = res.headers.get_all('Set-Cookie')
        for cookie in setCookie:
            cookies.append(self.cookieParser(cookie))
        csrfToken = res.headers.get('X-CSRF-Token')
        status = res.status
        self.headers = {'Referer': 'https://' + self.host}
        return status, cookies, csrfToken, json.loads(data.decode("utf-8"))

    def getSession(self, cookie=None, csrfToken=None):
        """
        Retrieve the current session from the target server.

        Parameters
        ----------
        cookie : str
            The session cookie returned by the target server.
        csrfToken : str
            The CSRF token returned by the target server.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : dict
            A dictionary containing the response data returned by the target server.
        """
        headers = { "Cookie": cookie, "X-CSRF-Token": csrfToken , "Referer": 'https://' + self.host } if cookie else self.headers
        self.connection.request("GET", "/session/1/session", headers= headers)
        res = self.connection.getresponse()
        data = res.read()
        return res.status,json.loads(data.decode("utf-8"))
    
    def cookieParser(self, cookie):
        CookieJar = cookie.split(';')
        cookie_dict = {}
        for item in CookieJar:
            cookie_dict.update({item.split('=')[0] : item.split('=')[1] if len(item.split('=')) > 1 else True})
        return cookie_dict

    def setCookie(self, cookie, csrfToken):
        """
        Update the session cookie and CSRF token used for future requests.

        Parameters
        ----------
        cookie : str
            The session cookie returned by the target server.
        csrfToken : str
            The CSRF token returned by the target server.

        Returns
        -------
        None
        """
        self.headers.update = {'Cookie': cookie, 'X-CSRF-Token': csrfToken }

    def deleteSession(self, cookie=None, csrfToken=None):
        """
        Deletes the current session from the target server.

        Parameters
        ----------
        cookie : str, optional
            The session cookie returned by the target server.
        csrfToken : str, optional
            The CSRF token returned by the target server.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : bytes
            The response data returned by the target server.
        """
        headers = { "Cookie": cookie, "X-CSRF-Token": csrfToken if csrfToken else '' } if cookie else self.headers
        self.connection.request("DELETE", "/session/1/session", headers=headers)
        res = self.connection.getresponse()
        data = res.read()
        if res.status != 204:
            data = data.decode("utf-8")
            data = json.loads(data)
        return res.status, data
    
    def getToken(self, cookie=None, csrfToken=None):
        """
        Retrieves the current authentication token from the target server.

        Parameters
        ----------
        cookie : str, optional
            The session cookie returned by the target server.
        csrfToken : str, optional
            The CSRF token returned by the target server.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : dict
            A dictionary containing the authentication token and privileges returned by the target server.
        """
        headers = { "Cookie": cookie, "X-CSRF-Token": csrfToken , "Referer": 'https://' + self.host } if cookie and csrfToken else self.headers
        self.connection.request("GET", "/platform/18/auth/id", headers=headers)
        res = self.connection.getresponse()
        status = res.status
        data = res.read()
        if res.status == 200:
            data = data.decode("utf-8")
            data = json.loads(data) 
        else :
            data = {'ntoken': {'privilege': []}}
        return status, data

    def checkPrivilege(self, privilege : list , cookie=None, csrfToken=None):
        """
        Checks if the given privilege list is a subset of the current privileges.

        Parameters
        ----------
        privilege : list
            A list of privilege IDs to check.
        cookie : str, optional
            The session cookie returned by the target server.
        csrfToken : str, optional
            The CSRF token returned by the target server.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        result : bool
            True if all privileges in the given list are present in the current privileges, False otherwise.

        """
        status  , token = self.getToken(cookie=cookie, csrfToken=csrfToken)
        priv_list =  [x['id'] for x in token.get('ntoken', {}).get('privilege', {}) if x['permission'] != '-' ]
        return status, all(priv in priv_list for priv in privilege)
    
    def sendPAPIRequest(self, path, method, data=None, cookie=None, csrfToken=None):
        """
        Sends a PAPI request to the target server.

        Parameters
        ----------
        path : str
            The path of the PAPI request.
        method : str
            The HTTP method to use for the request.
        data : bytes, optional
            The data to send with the request.
        cookie : str, optional
            The session cookie returned by the target server.
        csrfToken : str, optional
            The CSRF token returned by the target server.

        Returns
        -------
        status : int
            The HTTP status code returned by the target server.
        data : bytes
            The response data returned by the target server.
        """
        headers = { "Cookie": cookie, "X-CSRF-Token": csrfToken , "Referer": 'https://' + self.host } if cookie and csrfToken else self.headers
        self.connection.request(method, path, data, headers=headers)
        res = self.connection.getresponse()
        data = res.read()
        return res.status, data  