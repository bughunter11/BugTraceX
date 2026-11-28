package com.bugtracex.app.util

object CdnDatabase {
    private val CDN_DB = mapOf(
        "CLOUDFLARE" to listOf("cloudflare", "cf-ray", "__cfduid", "__cf_bm", "cf-cache"),
        "AKAMAI" to listOf("akamai", "akamaighost", "akamaihd", "akamai-x"),
        "CLOUDFRONT" to listOf("cloudfront", "x-amz-cf", "amazon cloudfront", "awselb"),
        "FASTLY" to listOf("fastly", "fastly-debug"),
        "GOOGLE" to listOf("gws", "gfe", "google", "googlebot", "gstatic"),
        "AZURE_CDN" to listOf("azure", "windows-azure", "azureedge", "microsoft-azure"),
        "AWS_CLOUDFRONT" to listOf("cloudfront", "x-amz-cf", "x-amz-cf-id", "x-amz-cf-pop"),
        "ALIBABA_CDN" to listOf("tengine", "aliyun", "alicdn", "taobao"),
        "TENCENT_CDN" to listOf("tencent", "qq.com", "qcloud"),
        "HUAWEI_CLOUD" to listOf("huawei", "hwcdn"),
        "IMPERVA" to listOf("incapsula", "imperva", "visid_incap"),
        "SUCURI" to listOf("sucuri", "sucuri-firewall"),
        "STACKPATH" to listOf("stackpath", "maxcdn", "netdna"),
        "LIMELIGHT" to listOf("limelight", "llnw"),
        "LEVEL3" to listOf("level3", "level 3"),
        "EDGECAST" to listOf("edgecast", "verizon"),
        "CHINACACHE" to listOf("chinacache", "ccgslb"),
        "BUNNYCDN" to listOf("bunnycdn", "bunny.net"),
        "KEYCDN" to listOf("keycdn"),
        "CDN77" to listOf("cdn77"),
        "JSDELIVR" to listOf("jsdelivr"),
        "UNPKG" to listOf("unpkg"),
        "CDNJS" to listOf("cdnjs"),
        "OVH" to listOf("ovh", "ovhcloud"),
        "ARVANCLOUD" to listOf("arvancloud", "arvan"),
        "NETLIFY" to listOf("netlify"),
        "VERCEL" to listOf("vercel", "now.sh"),
        "HEROKU" to listOf("heroku", "herokuapp"),
        "GITHUB" to listOf("github", "githubusercontent"),
        "GITLAB" to listOf("gitlab"),
        "CLOUDINARY" to listOf("cloudinary"),
        "IMGIX" to listOf("imgix"),
        "NGINX" to listOf("nginx", "nginx/"),
        "APACHE" to listOf("apache", "httpd"),
        "LITESPEED" to listOf("litespeed", "lsws"),
        "IIS" to listOf("microsoft-iis", "iis/"),
        "TOMCAT" to listOf("tomcat", "apache-coyote"),
        "CADDY" to listOf("caddy"),
        "OPENRESTY" to listOf("openresty"),
        "VARNISH" to listOf("varnish"),
        "HAPROXY" to listOf("haproxy"),
        "TRAEFIK" to listOf("traefik"),
        "ENVOY" to listOf("envoy"),
        "SQUID" to listOf("squid"),
        "NODE" to listOf("node.js", "express"),
        "GUNICORN" to listOf("gunicorn"),
        "UVICORN" to listOf("uvicorn"),
        "KESTREL" to listOf("kestrel"),
        "JETTY" to listOf("jetty"),
        "UNDERTOW" to listOf("undertow"),
        "AWS_ELB" to listOf("awselb", "amazonelb", "elb", "awsalb", "awsalbcors"),
        "AWS_ALB" to listOf("alb", "application load balancer"),
        "KONG" to listOf("kong"),
        "ISTIO" to listOf("istio"),
        "LINKERD" to listOf("linkerd"),
        "WOWZA" to listOf("wowza"),
        "BRIGHTCOVE" to listOf("brightcove"),
        "JWPLAYER" to listOf("jwplayer"),
        "VIDYARD" to listOf("vidyard"),
        "VIMEO" to listOf("vimeo"),
        "YOUTUBE" to listOf("youtube", "googlevideo"),
        "CDNETWORKS" to listOf("cdnetworks"),
        "CHINANETCENTER" to listOf("chinanetcenter", "wangsu"),
        "BLUEMIX" to listOf("bluemix"),
        "NAVER" to listOf("naver"),
        "KAKAO" to listOf("kakao"),
    )

    private val SERVER_ONLY = setOf(
        "NGINX", "APACHE", "LITESPEED", "IIS", "TOMCAT", "CADDY", "OPENRESTY",
        "VARNISH", "HAPROXY", "TRAEFIK", "ENVOY", "SQUID", "NODE", "GUNICORN",
        "UVICORN", "KESTREL", "JETTY", "UNDERTOW", "WEBLOGIC", "WEBSHERE",
        "WILDFLY", "GLASSFISH", "NGINX_PLUS", "WOWZA"
    )

    private val CDN_PRIORITY = listOf(
        "CLOUDFLARE", "AKAMAI", "AWS_CLOUDFRONT", "FASTLY", "IMPERVA", "SUCURI",
        "AZURE_CDN", "GOOGLE", "ALIBABA_CDN", "TENCENT_CDN", "HUAWEI_CLOUD",
        "STACKPATH", "BUNNYCDN", "KEYCDN", "CDN77", "LIMELIGHT", "LEVEL3",
        "EDGECAST", "CHINACACHE", "CDNETWORKS", "CHINANETCENTER", "OVH",
        "ARVANCLOUD", "NETLIFY", "VERCEL", "HEROKU", "GITHUB", "GITLAB",
        "CLOUDINARY", "IMGIX", "AWS_ELB", "AWS_ALB", "KONG", "ISTIO", "LINKERD",
        "JSDELIVR", "UNPKG", "CDNJS", "BLUEMIX", "NAVER", "KAKAO", "VIMEO",
        "YOUTUBE", "VIDYARD", "JWPLAYER", "BRIGHTCOVE", "WOWZA"
    )

    fun detectCdn(serverHeader: String?, headers: Map<String, String>): String {
        val serverLower = serverHeader?.lowercase() ?: ""
        val hdrNames = headers.keys.joinToString(" ") { it.lowercase() }
        val hdrValues = headers.values.joinToString(" ").lowercase()
        val hdrHay = "$hdrNames $hdrValues"

        // Check server header only for known servers
        if (serverLower.isNotEmpty()) {
            for (name in SERVER_ONLY) {
                for (key in CDN_DB[name] ?: emptyList()) {
                    if (key in serverLower) return name
                }
            }
        }

        // Check server header for CDN providers
        if (serverLower.isNotEmpty()) {
            for (name in CDN_PRIORITY) {
                for (key in CDN_DB[name] ?: emptyList()) {
                    if (key in serverLower) return name
                }
            }
        }

        // Check header names
        for (name in CDN_PRIORITY) {
            for (key in CDN_DB[name] ?: emptyList()) {
                if (key in hdrNames) return name
            }
        }

        // Check header values
        for (name in CDN_PRIORITY) {
            for (key in CDN_DB[name] ?: emptyList()) {
                if (key in hdrValues) return name
            }
        }

        // Fallback
        if (serverHeader?.isNotEmpty() == true) {
            val clean = serverHeader.split('/', ' ', '(')[0].trim().uppercase()
            return if (clean.isNotEmpty()) clean.take(18) else "UNKNOWN"
        }

        return "UNKNOWN"
    }
}


