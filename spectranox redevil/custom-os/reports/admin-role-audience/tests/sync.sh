# Copy the api without private files; never the owner's config, vault, uploads.
rm -rf /f/tmp-os-audience-test/site/api.new; mkdir -p /f/tmp-os-audience-test/site/api
cd "/d/newprojects/spectranoxs-7-8-26/spectranox-api/api"
for f in *.php .htaccess; do case $f in *.local.php) ;; *) cp "$f" /f/tmp-os-audience-test/site/api/;; esac; done
mkdir -p /f/tmp-os-audience-test/site/api/{uploads,data,usersdp}
