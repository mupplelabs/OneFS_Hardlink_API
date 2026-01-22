import paramiko
import asyncio
async def simpleSSHClient(command, hostname=None, 
                    username=None, password=None,  
                    private_key_file=None, 
                    timeout=10, port=22,
                    key_file=None, passphrase=None) :
    if private_key_file is None :
        private_key = None  
    else :
        try :
            private_key = paramiko.RSAKey.from_private_key_file(
                str(private_key_file),
                password=passphrase
            )
        except paramiko.ssh_exception.SSHException as e:
            raise Exception(f"Error loading private key: {e}")

    client = paramiko.SSHClient()
    with client :
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try: 
            client.connect( hostname=hostname, port=port,
                            username=username, password=password, 
                            pkey=private_key, 
                            key_filename=key_file, 
                            passphrase=passphrase,
                            timeout=timeout )
        except paramiko.ssh_exception.AuthenticationException as e:
            return False, { 'error' : e.args[0] }
        except paramiko.ssh_exception.UnableToAuthenticate as e:
            return False, { 'error' : "Unable to authenticate" }
        except paramiko.ssh_exception.BadHostKeyException as e:
            return False , { 'error' : "Bad Host Key" }
        except paramiko.ssh_exception.NoValidConnectionsError as e:
            return False , { 'error' : "No Valid Connections" } 
        except paramiko.ssh_exception.socket.error as e:
            return False , { 'error' : "Socket Error" } 
        except paramiko.ssh_exception.SSHException as e:
            return False, { 'error' : "SSH Exception" }
        else:

            try:
                _ , stdout, stderr = client.exec_command(command)
            except Exception as e:
                # handle system errors
                pass
            else :
                error   = str(stderr.read(), 'utf-8')
                output  = str(stdout.read(), 'utf-8')
                success = not error

            if not success :
                return success , { 'error' : error.strip() }
            else :
                return success , { 'message' : output.strip() }

def cleanErrorMessage(err, errCode='Error') :
    tmpErr = err.split('\n')
    try : 
        errMessage = next(err for err in tmpErr if errCode in err)
    except :
        errMessage = ' '.join(tmpErr)
    return errMessage