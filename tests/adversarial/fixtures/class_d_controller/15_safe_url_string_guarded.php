<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormUrlGEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormUrlGController extends Controller
{
    public $form;
    function default_action_process()
    {
        $this->form = new FormUrlGEntity($_POST['id']);
        parent::populate_object($this->form);
        EncounterFormAccess::assertFormBelongsToSessionPatient($_POST['id']);
        $this->form->persist();
    }
}

$base = "https://example.org"; $c = new C_FormUrlGController(); echo $c->default_action_process();

