package com.example.patientapp.service;

import com.example.patientapp.dto.LoginRequest;
import com.example.patientapp.dto.RegisterRequest;
import com.example.patientapp.model.Admin;
import com.example.patientapp.model.Doctor;
import com.example.patientapp.model.DoctorStatus;
import com.example.patientapp.model.Logs;
import com.example.patientapp.model.Patient;
import com.example.patientapp.model.Role;
import com.example.patientapp.repository.AdminRepository;
import com.example.patientapp.repository.DoctorRepository;
import com.example.patientapp.repository.LogsRepository;
import com.example.patientapp.repository.PatientRepository;
import java.util.Map;
import jakarta.transaction.Transactional;

import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

import org.springframework.security.crypto.password.PasswordEncoder;



@Service
public class AuthService {

    private final PatientRepository patientRepository;
    private final DoctorRepository doctorRepository;
    private final AdminRepository adminRepository;
    private final PasswordEncoder passwordEncoder;
    private final LogsRepository logsRepository;
    
    public AuthService(PatientRepository patientRepository,
                       DoctorRepository doctorRepository,
                       AdminRepository adminRepository,
                       PasswordEncoder passwordEncoder,
                       LogsRepository logsRepository) {
        this.patientRepository = patientRepository;
        this.doctorRepository = doctorRepository;
        this.adminRepository = adminRepository;
        this.passwordEncoder = passwordEncoder;
        this.logsRepository=logsRepository;
    }

    // — Register —
    @Transactional
    public Object register(RegisterRequest req) {
        if (req.getRole() == null) {
            throw new RuntimeException("role is required: PATIENT, DOCTOR, or ADMIN");
        }
        Object result = switch (req.getRole()) {
            case PATIENT -> registerPatient(req);
            case DOCTOR  -> registerDoctor(req);
            case ADMIN   -> registerAdmin(req);
        };
        logsRepository.save(
            new Logs(
                "Account Register",
                req.getEmail(),
                req.getRole().name(),
                null,
                LocalDateTime.now()
            )
        );
        return result;
    }

    private Patient registerPatient(RegisterRequest req) {
        Patient p = new Patient();
        p.setName(req.getName());
        p.setEmail(req.getEmail());
        p.setPassword(passwordEncoder.encode(req.getPassword()));
        p.setPhone(req.getPhone());
        p.setAddress(req.getAddress());
        p.setDob(req.getDob());
        p.setRole(Role.PATIENT);     
        return patientRepository.save(p);
    }

    private Doctor registerDoctor(RegisterRequest req) {

        // ✅ Check duplicate email
        if (doctorRepository.existsByEmail(req.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        Doctor d = new Doctor();
        d.setName(req.getName());
        d.setEmail(req.getEmail());
        d.setPassword(passwordEncoder.encode(req.getPassword()));
        d.setPhone(req.getPhone());
        d.setSpecialization(req.getSpecialization());

        // ✅ Availability JSON
        if (req.getStartTime() != null && req.getEndTime() != null) {
            d.setAvailability(buildAvailabilityJson(req.getStartTime(), req.getEndTime()));
        }

        // ✅ Status is already default = PENDING (good design)
        return doctorRepository.save(d);
    }

    private Admin registerAdmin(RegisterRequest req) {
        Admin a = new Admin();
        a.setName(req.getName());
        a.setEmail(req.getEmail());
        a.setPassword(passwordEncoder.encode(req.getPassword()));
        a.setRole(req.getAdminRole());
        return adminRepository.save(a);
    }

    // — Login —

    public Object login(LoginRequest req) {
    	if (req.getRole() == null) {
    	    throw new RuntimeException("role is required: PATIENT, DOCTOR, or ADMIN");
    	}

    	Object result= switch (req.getRole()) {

    	    case PATIENT -> {
    	        Patient p = patientRepository.findByEmail(req.getEmail())
    	                .orElseThrow(() ->
    	                        new RuntimeException("No patient found with email: " + req.getEmail()));
    	        if (!passwordEncoder.matches(req.getPassword(), p.getPassword())) {
    	            throw new RuntimeException("Incorrect password");
    	        }

				yield p;

    	    }

    	    case DOCTOR -> {
    	        Doctor d = doctorRepository.findByEmail(req.getEmail())
    	                .orElseThrow(() ->
    	                        new RuntimeException("No doctor found with email: " + req.getEmail()));
    	        if (!passwordEncoder.matches(req.getPassword(), d.getPassword())) {
    	            throw new RuntimeException("Incorrect password");
    	        }


    	        if (d.getStatus() != DoctorStatus.APPROVED) {
    	            throw new RuntimeException("Doctor account not approved yet");
    	        }
    

    	        
				yield d;

    	    }

    	    case ADMIN -> {
    	        Admin a = adminRepository.findByEmail(req.getEmail())
    	                .orElseThrow(() ->
    	                        new RuntimeException("No admin found with email: " + req.getEmail()));
    	        if (!passwordEncoder.matches(req.getPassword(), a.getPassword())) {
    	            throw new RuntimeException("Incorrect password");
    	        }

				yield a;

    	    }
    	};
    	
    	logsRepository.save(
	            new Logs(
	                    "Logged In",
	                    req.getEmail(),
	                    req.getRole().name(),
	                    null,
	                    LocalDateTime.now()
	            )
	);
    	
    	return result;
    }

    

	public void logout(String email, String role) {
	
	    logsRepository.save(
	        new Logs(
	            "Logged Out",
	            email,
	            role.toUpperCase(),
	            null,
	            LocalDateTime.now()
	        )
	    );
	}

    
    
    // — Helper —

    /**
     * Produces the JSON string stored in the availability column.
     * e.g. buildAvailabilityJson("09:00", "17:00")
     *   -> {"startTime":"09:00","endTime":"17:00"}
     */
    public static String buildAvailabilityJson(String startTime, String endTime) {
        return "{\"startTime\":\"" + startTime + "\",\"endTime\":\"" + endTime + "\"}";
    }
}