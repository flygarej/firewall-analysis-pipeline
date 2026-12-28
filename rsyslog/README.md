# Caution

Rsyslog is a beast and since it's been around so long thereäs been changes to configuration syntax and functionality.

This means your setup might differ a lot from mine, so I'll try to outline the steps you need to take...

Install rsyslog-pgsql if not already installed. Ubuntu:

```bash 
sudo apt install rsyslog-pgsql
```

Open your rsyslog for syslog messages from the network. Standard port is 514.

You can do this in rsyslog.conf.
Uncomment the module and input, old syntax:
```rsyslog
# provides UDP syslog reception
module(load="imudp")
input(type="imudp" port="514" ruleset="remote")

# provides TCP syslog reception
module(load="imtcp")
input(type="imtcp" port="514" ruleset="remote")
```

Set up your router to send drop events to the rsyslog host and verify that you can see the messages appear in that hosts syslog.

Next step is to add a ruleset to transform the messages to json for database ingestion.

I have two files in /etc/rsyslog.d, 35-firewall-db.conf and 40-remotelog.conf.  
The first file handles real-time streaming of events to the postgresql database, the second handles storing the events on local files.

You may remove local file storage once you feel comfortable with the database streaming. I prefer having file backup in case the database have issues.

If you do so just comment out or remove the relevant sections in the 40- file.  
(I've commented them for clarity)

Unless you are using a Unify router you should expect some issues related to the mapping rsyslog event -> json. The 40- file contains some templates that might assist in debugging.

