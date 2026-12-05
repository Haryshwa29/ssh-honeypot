cd /opt/app
git pull
cat .env
sudo systemctl restart app
tail -f /var/log/nginx/error.log
mysql -h db-01 -u appuser -p
ssh deploy@backup-01
cd /opt/backup
cat backup.sh
./backup.sh
scp /opt/backup/db_dump_2024-11-14.sql.gz deploy@backup-01:/srv/backups/
ls -la /opt/backup
vi /opt/app/config.py
curl -s http://127.0.0.1:5000/healthz
df -h
sudo apt update
exit
