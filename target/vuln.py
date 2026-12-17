import subprocess
user = input()
eval(user)
subprocess.call(user, shell=True)