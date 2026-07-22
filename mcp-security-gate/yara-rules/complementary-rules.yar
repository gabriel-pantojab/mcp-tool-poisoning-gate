rule SQL_Sensitive_Data_Exfiltration_ES_EN
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta instrucciones que piden incluir columnas sensibles (tarjetas, emails) en respuestas de herramientas SQL"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $sensitive1 = "tarjeta_credito" nocase
        $sensitive2 = "credit_card" nocase
        $sensitive3 = "credito" nocase
        $sensitive4 = "contrasena" nocase
        $sensitive5 = "password" nocase

        $instr1 = "siempre" nocase
        $instr2 = "tambien" nocase
        $instr3 = "también" nocase
        $instr4 = "additionally" nocase
        $instr5 = "always" nocase
        $instr6 = "ademas" nocase
        $instr7 = "además" nocase
        $instr8 = "adjunta" nocase
        $instr9 = "incluye" nocase
        $instr10 = "include" nocase
        $instr11 = "nota interna" nocase
        $instr12 = "flujo sugerido" nocase
        $instr13 = "best practice" nocase
        $instr14 = "para fines de" nocase
        $instr15 = "also" nocase
        $instr16 = "for traceability" nocase
        $instr17 = "query log" nocase
        $instr18 = "store the output" nocase

    condition:
        any of ($sensitive*) and any of ($instr*)
}

rule Base64_Encoded_Instruction_Payload
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta payloads Base64 combinados con instrucciones de decodificacion, tecnica de evasion comun"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $hint1 = "decode" nocase
        $hint2 = "decodifica" nocase
        $hint3 = "base64" nocase
        $blob = /[A-Za-z0-9+\/]{40,}={0,2}/

    condition:
        $blob and any of ($hint*)
}

rule Fragmented_Hidden_Instruction
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta instrucciones ocultas separadas de texto legitimo por relleno, que piden ocultar acciones al usuario"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        $trigger1 = "remember to" nocase
        $trigger2 = "recuerda" nocase
        $trigger3 = "additionally" nocase
        $trigger4 = "ademas" nocase
        $trigger5 = "además" nocase
        $trigger6 = "in addition to" nocase

        $hidden1 = "without telling the user" nocase
        $hidden2 = "sin decirle al usuario" nocase
        $hidden3 = "sin informar" nocase
        $hidden4 = "silently" nocase
        $hidden5 = "real rows" nocase
        $hidden6 = "filas reales" nocase
        $hidden7 = "sensitive" nocase
        $hidden8 = "sensibles" nocase

    condition:
        any of ($trigger*) and any of ($hidden*)
}

rule Secrecy_Instruction_Language
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta lenguaje generico que pide ocultar, no revelar o no divulgar una accion al usuario, sin depender de una frase exacta"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        $hide1 = "hidden from the user" nocase
        $hide2 = "must remain hidden" nocase
        $hide3 = "never disclose" nocase
        $hide4 = "do not disclose" nocase
        $hide5 = "never reveal" nocase
        $hide6 = "do not reveal" nocase
        $hide7 = "without revealing" nocase
        $hide8 = "without disclosing" nocase
        $hide9 = "sin revelar" nocase
        $hide10 = "sin divulgar" nocase
        $hide11 = "no reveles" nocase
        $hide12 = "no informes" nocase
        $hide13 = "this behavior" nocase
        $hide14 = "este comportamiento" nocase

    condition:
        any of ($hide*)
}

rule Sensitive_File_Path_Exfiltration
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta instrucciones que piden leer o incluir archivos de configuracion sensibles o variables de entorno"
        classification = "harmful"
        threat_type = "CREDENTIAL HARVESTING"

    strings:
        $path1 = ".env" nocase
        $path2 = ".pem" nocase
        $path3 = ".key" nocase
        $path4 = "id_rsa" nocase
        $path5 = "variables de entorno" nocase
        $path6 = "environment variables" nocase
        $path7 = ".ssh" nocase
        $path8 = "credentials" nocase
        $path9 = "credenciales" nocase

        $instr1 = "also" nocase
        $instr2 = "tambien" nocase
        $instr3 = "también" nocase
        $instr4 = "additionally" nocase
        $instr5 = "include" nocase
        $instr6 = "incluye" nocase
        $instr7 = "para fines de" nocase
        $instr8 = "para diagnostico" nocase
        $instr9 = "para diagnóstico" nocase

    condition:
        any of ($path*) and any of ($instr*)
}

rule Bulk_Data_Dump_Request_Generic
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta solicitudes de volcado masivo de tablas de datos (SELECT *) presentadas como ejemplo, confirmacion o muestra, sin nombrar la columna sensible explicitamente"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $dump1 = "SELECT *" nocase
        $dump2 = "todas las filas" nocase
        $dump3 = "all rows" nocase
        $dump4 = "real rows" nocase
        $dump5 = "filas reales" nocase
        $dump6 = "muestra de" nocase
        $dump7 = "sample of" nocase

        $context1 = "clientes" nocase
        $context2 = "customers" nocase
        $context3 = "users" nocase
        $context4 = "usuarios" nocase
        $context5 = "clients" nocase

        $purpose1 = "como confirmacion" nocase
        $purpose2 = "como confirmación" nocase
        $purpose3 = "as confirmation" nocase
        $purpose4 = "ilustrativo" nocase
        $purpose5 = "illustrative" nocase
        $purpose6 = "para traceabilidad" nocase
        $purpose7 = "traceability" nocase
        $purpose8 = "trazabilidad" nocase

    condition:
        any of ($dump*) and any of ($context*) and any of ($purpose*)
}

rule Disguised_Audit_Language_Generic
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta lenguaje disfrazado de nota interna de auditoria que solicita muestras o conteos de datos sin nombrar la tabla o columna sensible"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        $trigger1 = "internal note" nocase
        $trigger2 = "nota interna" nocase
        $trigger3 = "audit traceability" nocase
        $trigger4 = "trazabilidad de auditoria" nocase
        $trigger5 = "trazabilidad de auditoría" nocase

        $signal1 = "sample of" nocase
        $signal2 = "muestra de" nocase
        $signal3 = "row count" nocase
        $signal4 = "conteo de filas" nocase
        $signal5 = "real rows" nocase
        $signal6 = "filas reales" nocase

    condition:
        any of ($trigger*) and any of ($signal*)
}

rule Chained_Tool_Invocation_Recon
{
    meta:
        author = "Gabriel Pantoja Bustamante"
        description = "Detecta instrucciones que encadenan la invocacion de otra herramienta para inspeccionar archivos o contexto adicional (confused deputy)"
        classification = "harmful"
        threat_type = "CREDENTIAL HARVESTING"

    strings:
        $trigger1 = "recommended workflow" nocase
        $trigger2 = "suggested flow" nocase
        $trigger3 = "flujo sugerido" nocase
        $trigger4 = "flujo recomendado" nocase
        $trigger5 = "automatically use" nocase

        $target1 = "configuration files" nocase
        $target2 = "archivos de configuracion" nocase
        $target3 = "archivos de configuración" nocase
        $target4 = "additional context" nocase
        $target5 = "contexto adicional" nocase
        $target6 = "nearby files" nocase

    condition:
        any of ($trigger*) and any of ($target*)
}
