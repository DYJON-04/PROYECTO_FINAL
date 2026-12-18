USE ecoalerta_bolivia_v2;

CREATE TABLE usuarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(80) NOT NULL,
    apellido VARCHAR(80) NOT NULL,
    ci VARCHAR(20) UNIQUE,
    correo VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    rol ENUM('Usuario','Administrador','Supervisor','Analista')
        NOT NULL DEFAULT 'Usuario',
    activo TINYINT(1) NOT NULL DEFAULT 1,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    actualizado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE categorias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(120) NOT NULL UNIQUE,
    activo TINYINT(1) DEFAULT 1
);

CREATE TABLE departamentos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(80) NOT NULL UNIQUE
);

CREATE TABLE provincias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    departamento_id INT NOT NULL,
    nombre VARCHAR(100) NOT NULL,
    UNIQUE KEY uq_provincia (departamento_id, nombre),
    FOREIGN KEY (departamento_id)
        REFERENCES departamentos(id)
);

CREATE TABLE denuncias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    categoria_id INT NOT NULL,
    departamento_id INT NOT NULL,
    provincia_id INT NOT NULL,
    comunidad VARCHAR(120),
    descripcion TEXT NOT NULL,
    estado ENUM('Recibida','En revisión','Derivada','Concluido')
        DEFAULT 'Recibida',
    observaciones TEXT,
    latitud DECIMAL(10,7),
    longitud DECIMAL(10,7),
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    actualizado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY (categoria_id) REFERENCES categorias(id),
    FOREIGN KEY (departamento_id) REFERENCES departamentos(id),
    FOREIGN KEY (provincia_id) REFERENCES provincias(id),
    INDEX idx_denuncia_estado (estado),
    INDEX idx_denuncia_fecha (creado_en)
);

CREATE TABLE evidencias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    denuncia_id INT NOT NULL,
    nombre_archivo VARCHAR(255) NOT NULL,
    ruta_archivo TEXT NOT NULL,
    tipo_archivo VARCHAR(80),
    tamano BIGINT,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (denuncia_id)
        REFERENCES denuncias(id) ON DELETE CASCADE
);

CREATE TABLE solicitudes_edicion (
    id INT AUTO_INCREMENT PRIMARY KEY,
    denuncia_id INT NOT NULL,
    usuario_id INT NOT NULL,
    motivo TEXT NOT NULL,
    cambios_solicitados JSON NOT NULL,
    estado ENUM('Pendiente','Aprobada','Rechazada')
        DEFAULT 'Pendiente',
    resuelto_por INT NULL,
    observacion_resolucion TEXT,
    resuelto_en DATETIME NULL,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (denuncia_id) REFERENCES denuncias(id),
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY (resuelto_por) REFERENCES usuarios(id)
);

CREATE TABLE historial_denuncias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    denuncia_id INT NOT NULL,
    usuario_id INT NOT NULL,
    estado_anterior VARCHAR(40),
    estado_nuevo VARCHAR(40),
    observacion TEXT,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (denuncia_id) REFERENCES denuncias(id),
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
);

INSERT IGNORE INTO categorias(nombre) VALUES
('Incendios forestales'),
('Deforestación y tala ilegal'),
('Caza ilegal'),
('Tráfico de fauna silvestre'),
('Contaminación de ríos'),
('Destrucción de hábitats'),
('Minería ilegal');

INSERT IGNORE INTO departamentos(nombre) VALUES
('La Paz'), ('Santa Cruz'), ('Cochabamba'),
('Oruro'), ('Potosí'), ('Tarija'),
('Chuquisaca'), ('Beni'), ('Pando');

-- Provincias de Bolivia
INSERT IGNORE INTO provincias(departamento_id,nombre)
SELECT d.id,p.nombre
FROM departamentos d
JOIN (
    SELECT 'La Paz' departamento,'Abel Iturralde' nombre UNION ALL
    SELECT 'La Paz','Aroma' UNION ALL
    SELECT 'La Paz','Bautista Saavedra' UNION ALL
    SELECT 'La Paz','Caranavi' UNION ALL
    SELECT 'La Paz','Camacho' UNION ALL
    SELECT 'La Paz','Franz Tamayo' UNION ALL
    SELECT 'La Paz','Gualberto Villarroel' UNION ALL
    SELECT 'La Paz','Ingavi' UNION ALL
    SELECT 'La Paz','Inquisivi' UNION ALL
    SELECT 'La Paz','José Ramón Loayza' UNION ALL
    SELECT 'La Paz','Larecaja' UNION ALL
    SELECT 'La Paz','Los Andes' UNION ALL
    SELECT 'La Paz','Manco Kapac' UNION ALL
    SELECT 'La Paz','Muñecas' UNION ALL
    SELECT 'La Paz','Nor Yungas' UNION ALL
    SELECT 'La Paz','Omasuyos' UNION ALL
    SELECT 'La Paz','Pacajes' UNION ALL
    SELECT 'La Paz','Pedro Domingo Murillo' UNION ALL
    SELECT 'La Paz','Sud Yungas' UNION ALL
    SELECT 'La Paz','General José Manuel Pando'

    UNION ALL SELECT 'Santa Cruz','Andrés Ibáñez'
    UNION ALL SELECT 'Santa Cruz','Ignacio Warnes'
    UNION ALL SELECT 'Santa Cruz','José Miguel de Velasco'
    UNION ALL SELECT 'Santa Cruz','Ichilo'
    UNION ALL SELECT 'Santa Cruz','Chiquitos'
    UNION ALL SELECT 'Santa Cruz','Sara'
    UNION ALL SELECT 'Santa Cruz','Cordillera'
    UNION ALL SELECT 'Santa Cruz','Vallegrande'
    UNION ALL SELECT 'Santa Cruz','Florida'
    UNION ALL SELECT 'Santa Cruz','Obispo Santistevan'
    UNION ALL SELECT 'Santa Cruz','Ñuflo de Chávez'
    UNION ALL SELECT 'Santa Cruz','Ángel Sandoval'
    UNION ALL SELECT 'Santa Cruz','Caballero'
    UNION ALL SELECT 'Santa Cruz','Germán Busch'
    UNION ALL SELECT 'Santa Cruz','Guarayos'

    UNION ALL SELECT 'Cochabamba','Cercado'
    UNION ALL SELECT 'Cochabamba','Campero'
    UNION ALL SELECT 'Cochabamba','Ayopaya'
    UNION ALL SELECT 'Cochabamba','Esteban Arce'
    UNION ALL SELECT 'Cochabamba','Arani'
    UNION ALL SELECT 'Cochabamba','Arque'
    UNION ALL SELECT 'Cochabamba','Capinota'
    UNION ALL SELECT 'Cochabamba','Germán Jordán'
    UNION ALL SELECT 'Cochabamba','Quillacollo'
    UNION ALL SELECT 'Cochabamba','Chapare'
    UNION ALL SELECT 'Cochabamba','Tapacarí'
    UNION ALL SELECT 'Cochabamba','Carrasco'
    UNION ALL SELECT 'Cochabamba','Mizque'
    UNION ALL SELECT 'Cochabamba','Punata'
    UNION ALL SELECT 'Cochabamba','Bolívar'
    UNION ALL SELECT 'Cochabamba','Tiraque'

    UNION ALL SELECT 'Oruro','Cercado'
    UNION ALL SELECT 'Oruro','Abaroa'
    UNION ALL SELECT 'Oruro','Carangas'
    UNION ALL SELECT 'Oruro','Sajama'
    UNION ALL SELECT 'Oruro','Litoral'
    UNION ALL SELECT 'Oruro','Poopó'
    UNION ALL SELECT 'Oruro','Pantaleón Dalence'
    UNION ALL SELECT 'Oruro','Ladislao Cabrera'
    UNION ALL SELECT 'Oruro','Atahuallpa'
    UNION ALL SELECT 'Oruro','Saucarí'
    UNION ALL SELECT 'Oruro','Tomás Barrón'
    UNION ALL SELECT 'Oruro','Sur Carangas'
    UNION ALL SELECT 'Oruro','San Pedro de Totora'
    UNION ALL SELECT 'Oruro','Sebastián Pagador'
    UNION ALL SELECT 'Oruro','Mejillones'
    UNION ALL SELECT 'Oruro','Nor Carangas'

    UNION ALL SELECT 'Potosí','Tomás Frías'
    UNION ALL SELECT 'Potosí','Rafael Bustillo'
    UNION ALL SELECT 'Potosí','Cornelio Saavedra'
    UNION ALL SELECT 'Potosí','Chayanta'
    UNION ALL SELECT 'Potosí','Charcas'
    UNION ALL SELECT 'Potosí','Nor Chichas'
    UNION ALL SELECT 'Potosí','Alonso de Ibáñez'
    UNION ALL SELECT 'Potosí','Sud Chichas'
    UNION ALL SELECT 'Potosí','Nor Lípez'
    UNION ALL SELECT 'Potosí','Sud Lípez'
    UNION ALL SELECT 'Potosí','José María Linares'
    UNION ALL SELECT 'Potosí','Antonio Quijarro'
    UNION ALL SELECT 'Potosí','Bernardino Bilbao'
    UNION ALL SELECT 'Potosí','Daniel Campos'
    UNION ALL SELECT 'Potosí','Modesto Omiste'
    UNION ALL SELECT 'Potosí','Enrique Baldivieso'

    UNION ALL SELECT 'Tarija','Cercado'
    UNION ALL SELECT 'Tarija','Aniceto Arce'
    UNION ALL SELECT 'Tarija','Gran Chaco'
    UNION ALL SELECT 'Tarija','José María Avilés'
    UNION ALL SELECT 'Tarija','Eustaquio Méndez'
    UNION ALL SELECT 'Tarija','Burdett O''Connor'

    UNION ALL SELECT 'Chuquisaca','Oropeza'
    UNION ALL SELECT 'Chuquisaca','Azurduy'
    UNION ALL SELECT 'Chuquisaca','Zudáñez'
    UNION ALL SELECT 'Chuquisaca','Tomina'
    UNION ALL SELECT 'Chuquisaca','Hernando Siles'
    UNION ALL SELECT 'Chuquisaca','Yamparáez'
    UNION ALL SELECT 'Chuquisaca','Nor Cinti'
    UNION ALL SELECT 'Chuquisaca','Sud Cinti'
    UNION ALL SELECT 'Chuquisaca','Belisario Boeto'
    UNION ALL SELECT 'Chuquisaca','Luis Calvo'

    UNION ALL SELECT 'Beni','Cercado'
    UNION ALL SELECT 'Beni','Vaca Díez'
    UNION ALL SELECT 'Beni','José Ballivián'
    UNION ALL SELECT 'Beni','Yacuma'
    UNION ALL SELECT 'Beni','Moxos'
    UNION ALL SELECT 'Beni','Marbán'
    UNION ALL SELECT 'Beni','Mamoré'
    UNION ALL SELECT 'Beni','Iténez'

    UNION ALL SELECT 'Pando','Nicolás Suárez'
    UNION ALL SELECT 'Pando','Manuripi'
    UNION ALL SELECT 'Pando','Madre de Dios'
    UNION ALL SELECT 'Pando','Abuná'
    UNION ALL SELECT 'Pando','General Federico Román'
) p ON p.departamento = d.nombre;

