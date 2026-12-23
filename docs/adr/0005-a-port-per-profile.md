# Each local port is one environment and one profile

pgauth and chauth read the environment from the database name a client connects to. MongoDB clients name no database when they connect, and one connection serves every database, so the port is the address: a listener is bound to one environment and one profile. Reading and writing are two URIs, and a program that writes does so visibly.

Port 27017 is refused, and `mongoauth env add` gives out ports from 27117: a client that is given an empty URI connects to 27017, and an unset variable must not end on an environment.

Every URI carries `directConnection=true`, because a driver that discovers the replica set would try to reach the members itself.
